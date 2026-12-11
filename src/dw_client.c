#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <argp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <stdbool.h>

#include "dw_debug.h"
#include "distrib.h"
#include "message.h"
#include "connection.h"
#include "timespec.h"
#include "ccmd.h"
#include "address_utils.h"
#include "queue.h"


#ifdef DPDK_ENABLED
#include "dw_dpdk.h"
#include "thread_affinity.h"
#include <rte_ethdev.h>
#include <rte_lcore.h>
#include <rte_launch.h>
static unsigned dpdk_tx_lcore = RTE_MAX_LCORE;
#endif

//__thread char thread_name[16];

int use_wait_spinning = 0;
int use_nano = 0;

queue_t* ccmd = NULL; // chain of commands

SSL_CTX *client_ssl_ctx = NULL;

FILE *output_fp = NULL; // output file 
// TODO : adding a header option for the output file (in case of csv ?)

// enumerate the types of file output, other formats can be added later
typedef enum {
    OUTPUT_FORMAT_TXT,
    OUTPUT_FORMAT_CSV
} output_format_t;

unsigned int default_compute_us = 1000;

pd_spec_t send_pkt_size_pd = { .prob = FIXED, .val = 1024, .std = NAN, .min = NAN, .max = NAN };
pd_spec_t send_period_us_pd = { .prob = FIXED, .val = 100000, .std = NAN, .min = NAN, .max = NAN };
pd_spec_t send_rate_pd = { .prob = FIXED, .val = 10, .std = NAN, .min = NAN, .max = NAN };
pd_spec_t load_offset_pd = { .prob = FIXED, .val = -1, .std = NAN, .min = NAN, .max = NAN };
pd_spec_t store_offset_pd = { .prob = FIXED, .val = -1, .std = NAN, .min = NAN, .max = NAN };

unsigned long default_resp_size = 512;

int no_delay = 1;
int use_per_session_output = 0;
int use_interactive_pso = 0;
int conn_retry_num = 0;
int conn_retry_period_ms = 200;
int conn_nonblock = 0;
int conn_times = 0;
int staggered_send = 0;
int seed = -1;

#ifdef DPDK_ENABLED
static int use_dpdk = 0;
static uint8_t dpdk_dest_mac[6];
#endif

struct argp_client_arguments {
    int num_sessions;
    int num_threads;
    char clienthostport[MAX_HOSTPORT_STRLEN];
    char nodehostport[MAX_HOSTPORT_STRLEN];

    // parsing phase
    pd_spec_t last_resp_size;

    queue_t* reserved_fwd_replies; // resp_size -> NULL
    ccmd_node_t* last_reserved_used;
    int fwd_scope;
    int branching_degree;
    ccmd_node_t* curr_forward_begin;

    char* ssl_cert;    // --ssl-cert
    char* ssl_key;     // --ssl-key
    char* ssl_ca;      // --ssl-ca
    char* ssl_ciphers; // --ssl-ciphers
    char* ssl_ca_path; // --ssl-ca-path
    int ssl_verify;    // --ssl-verify
    int dpdk_tx_cpu;   // CPU for sender thread
    int dpdk_rx_cpu;   // CPU for receiver thread

    // output options
    char* output_file; // --output / --output-file / -o
    char output_sep; // separator for CSV output, default to comma
    bool output_header; // whether to print header in the output file
    output_format_t output_format; // file output format, deduced from file extension

} input_args;

#define MAX_THREADS 256
pthread_t sender[MAX_THREADS];
pthread_t receiver[MAX_THREADS];


#define TCPIP_HEADERS_SIZE 66
#define MIN_SEND_SIZE (sizeof(message_t) + 2 * sizeof(command_t))
#define MIN_REPLY_SIZE sizeof(message_t)

#define MAX_PKTS 1000000
#define MAX_RATES 1000000

clockid_t clk_id = CLOCK_REALTIME;
int clientSocket[MAX_THREADS];
long *usecs_send[MAX_THREADS];
long *usecs_elapsed[MAX_THREADS];
// abs start-time of the experiment
struct timespec ts_start;

unsigned long num_pkts = 1;

unsigned int ramp_step_secs = 0;   // used with --rate

proto_t proto = TCP;

struct sockaddr_in serveraddr;
struct sockaddr_in myaddr;

unsigned long pkts_per_session;

typedef struct {
    int thread_id;
    int conn_id;
    int first_pkt_id;
    int num_send_pkts;
} thread_data_t;

int idx(int pkt_id) {
    int val = use_per_session_output ? pkt_id % pkts_per_session : pkt_id;
    assert(val < MAX_PKTS);
    return val;
}

int try_connect(int* conn_sock, struct sockaddr_in target) {
    /*---- Create the socket. The three arguments are: ----*/
    /* 1) Internet domain 2) Stream socket 3) Default protocol (TCP in
    * this case) */
    if (proto == TCP || proto == TLS) {
        sys_check(*conn_sock = socket(AF_INET, SOCK_STREAM | (conn_nonblock ? SOCK_NONBLOCK : 0), 0));
        sys_check(setsockopt(*conn_sock, IPPROTO_TCP,
                            TCP_NODELAY, (void *)&no_delay,
                            sizeof(no_delay)));
    } else {
        *conn_sock = socket(AF_INET, SOCK_DGRAM | (conn_nonblock ? SOCK_NONBLOCK : 0), 0);
    }

    if (ntohs(myaddr.sin_port) != 0) {
        int val = 1;
        sys_check(setsockopt(*conn_sock, SOL_SOCKET, SO_REUSEADDR, (void *)&val, sizeof(val)));
    }

    /*---- Bind the address struct to the socket ----*/
    //dw_log("Binding to %s:%d\n", inet_ntoa(myaddr.sin_addr), ntohs(myaddr.sin_port));
    sys_check(bind(*conn_sock, (struct sockaddr *)&myaddr, sizeof(myaddr)));
    return connect(*conn_sock, (struct sockaddr *)&target, sizeof(target));
}

// Process a received reply message. Returns: 1 = success, -1 = error, -2 = timeout
int process_reply(message_t *m, int thread_id) {
    unsigned pkt_id = m->req_id;
    if (m->status != SUCCESS) {
        dw_log("REPLY reported an error - %s\n", msg_status_str(m->status));
        return m->status == ERR ? -1 : -2;
    }
    struct timespec ts_now;
    clock_gettime(clk_id, &ts_now);
    unsigned long usecs = use_nano
        ? (ts_now.tv_sec - ts_start.tv_sec) * 1000000000L + (ts_now.tv_nsec - ts_start.tv_nsec)
        : (ts_now.tv_sec - ts_start.tv_sec) * 1000000 + (ts_now.tv_nsec - ts_start.tv_nsec) / 1000;
    usecs_elapsed[thread_id][idx(pkt_id)] =
        usecs - usecs_send[thread_id][idx(pkt_id)];
    dw_log("thread_id: %d sess_id: %ld req_id %u elapsed %ld us\n", thread_id, pkt_id / pkts_per_session, pkt_id,
           usecs_elapsed[thread_id][idx(pkt_id)]);
    return 1;
}

void *thread_sender(void *data);
void output_result(long send_time, long elapsed_time, int pkt_id, int thread_id, int sess_id);
void cli_output(FILE *out_f, long send_time, long elapsed_time, int req_id, int thread_id, int session_id);
void txt_output(FILE *out_f, long send_time, long elapsed_time, int req_id, int thread_id, int session_id);
void csv_output(FILE *out_f, long send_time, long elapsed_time, int req_id, int thread_id, int session_id);

#ifdef DPDK_ENABLED
static int thread_sender_lcore(void *arg) {
    thread_sender(arg);
    return 0;
}
#endif

void *thread_sender(void *data) {
    thread_data_t *p = (thread_data_t *)data;

    sprintf(thread_name, "dwc_send_%d", p->thread_id);
    sys_check(prctl(PR_SET_NAME, thread_name, NULL, NULL, NULL));

    int thread_id = p->thread_id;
    int first_pkt_id = p->first_pkt_id;
    int num_send_pkts = p->num_send_pkts;
    struct timespec ts_now;

    // Init random number generators (one per sender thread)
    pd_init(seed + thread_id);

    clock_gettime(clk_id, &ts_now);

    message_t *m;
    conn_info_t *conn = conn_get_by_id(p->conn_id);

#ifdef DW_DEBUG
    ccmd_log(ccmd);
#endif

    for (int i = 0; i < num_send_pkts; i++) {
        int pkt_id = first_pkt_id + i;

        // remember time of send relative to ts_start
        struct timespec ts_send;
        clock_gettime(clk_id, &ts_send);

        usecs_send[thread_id][idx(pkt_id)] = use_nano ? ts_sub_ns(ts_send, ts_start) : ts_sub_us(ts_send, ts_start);
        usecs_elapsed[thread_id][idx(pkt_id)] = 0; // mark corresponding elapsed value as 0, i.e., non-valid 
                                                   // (in case we don't receive all packets back)

#ifdef DPDK_ENABLED
        if (use_dpdk) {
            struct rte_mbuf *tx = dpdk_alloc_tx_mbuf(dpdk_dest_mac);
            if (tx == NULL) {
                fprintf(stderr, "dpdk_alloc_tx_mbuf() failed at pkt %d\n", pkt_id);
                break;
            }
            m = dpdk_get_payload_ptr(tx);
            m->req_id = pkt_id;
            m->req_size = pd_sample(&send_pkt_size_pd);
            m->status = SUCCESS;
            ccmd_dump(ccmd, m);
            dpdk_set_payload_len(tx, m->req_size);
            if (rte_eth_tx_burst(dpdk_get_port(), 0, &tx, 1) == 0)
                rte_pktmbuf_free(tx);
            goto next_pkt;
        }
#endif
        m = conn_prepare_send_message(conn);

        // Issue a request to the server
        m->req_id = pkt_id;
        uint32_t pkt_size = pd_sample(&send_pkt_size_pd);
        if (pkt_size > m->req_size) {
            dw_log("unable to send pkt %d: pkt_size %u exceeds available space in send buffer %u", pkt_id, pkt_size, m->req_size);
            goto next_pkt;
        }
        m->req_size = pkt_size;
        if (!ccmd_dump(ccmd, m)) {
            dw_log("unable to send pkt %d: ccmd_dump() failed", pkt_id);
            goto next_pkt;
        }

        dw_log("sending %u bytes...\n", m->req_size);
        assert(m->req_size <= BUF_SIZE);
        #ifdef DW_DEBUG
            msg_log(m, "Sending msg: ");
        #endif

        if (!conn_start_send(conn, conn->target)) {
            fprintf(stderr,
                    "Forcing premature termination of sender thread while "
                    "attempting to send pkt %d\n",
                    pkt_id);
            break;
        }

    next_pkt:
        // wait / spin-wait before sending next packet based on the specified rate / period
        if (ramp_step_secs != 0 && pkt_id > 0) {
            long time_div = use_nano ? 1000000000L : 1000000L;
            int step_prev =
                usecs_send[thread_id][idx(pkt_id - 1)] / time_div / ramp_step_secs;
            int step =
                usecs_send[thread_id][idx(pkt_id)] / time_div / ramp_step_secs;
            int rate;
            while (step_prev++ < step) {
                int old_rate = 1000000.0 / send_period_us_pd.val;
                rate = pd_sample(&send_rate_pd);
                check(rate > 0, "Invalid rate %d sampled from %s", rate, pd_str(&send_rate_pd));
                send_period_us_pd.val = 1000000.0 / rate;
                if (rate != old_rate) {
                    dw_log("pkt_id: %d, old_rate: %d, rate: %d\n", pkt_id, old_rate, rate);
                }
            }
        }

        unsigned long period_ns = pd_sample(&send_period_us_pd) * 1000.0;
        dw_log("period_ns=%lu\n", period_ns);
        struct timespec ts_delta =
            (struct timespec) { period_ns / 1000000000, period_ns % 1000000000 };

        ts_now = ts_add(ts_now, ts_delta);

        if (use_wait_spinning) {
            struct timespec ts;
            do {
                clock_gettime(clk_id, &ts);
            } while (ts_leq(ts, ts_now));
        } else {
            sys_check(clock_nanosleep(clk_id, TIMER_ABSTIME, &ts_now, NULL));
        }
    }

    dw_log("Sender thread terminating\n");
    return 0;
}

void *thread_receiver(void *data) {
    const int thread_id = (int)(unsigned long)data;

    sprintf(thread_name, "dwc_recv_%d", thread_id);
    sys_check(prctl(PR_SET_NAME, thread_name, NULL, NULL, NULL));
    message_t *m = NULL;
    int recv = 0;

    if (staggered_send) {
        struct timespec ts_sync = ts_add(ts_start, (struct timespec) { .tv_sec = 0, .tv_nsec = 200000000l + thread_id * send_period_us_pd.val * 1000 / input_args.num_threads });
        clock_nanosleep(clk_id, TIMER_ABSTIME, &ts_sync, NULL);
    }

    memset(&usecs_send[thread_id][0], 0, sizeof(usecs_send[thread_id][0]) * MAX_PKTS);
    memset(&usecs_elapsed[thread_id][0], 0, sizeof(usecs_send[thread_id][0]) * MAX_PKTS);

    thread_data_t thr_data;
    thr_data.thread_id = thread_id;
    thr_data.num_send_pkts = pkts_per_session;

    int num_success = 0;
    int num_error = 0;
    int num_timedout = 0;

    int i_incr = 0;
    int pkt_i;
    while ((pkt_i = num_success + num_error + num_timedout) < num_pkts) {
        if (pkt_i % pkts_per_session == 0) {
            struct timespec ts1, ts2;
            if (conn_times)
                clock_gettime(CLOCK_MONOTONIC, &ts1);

#ifdef DPDK_ENABLED
            if (use_dpdk) {
                struct sockaddr_in dummy = {0};
                thr_data.conn_id = conn_alloc(-1, dummy, DPDK);
                check(thr_data.conn_id != -1, "conn_alloc() failed for DPDK");
                conn_set_status_by_id(thr_data.conn_id, READY);
                goto spawn_sender;
            }
#endif
            // Try to connect client socket to the server
            dw_log("Connecting to %s:%d (sess_id=%d) ...\n", inet_ntoa((struct in_addr) {serveraddr.sin_addr.s_addr}), ntohs(serveraddr.sin_port), (int) (pkt_i / pkts_per_session));
            int rv = 0;
            for (int conn_try = 1; conn_try <= conn_retry_num + 1; conn_try++) {
                rv = try_connect(&clientSocket[thread_id], serveraddr);
                if (rv == 0) {
                    dw_log("CONNECTED after %d attempts\n", conn_try);
                    break;
                } else if (rv == -1 && errno == EINPROGRESS) {
                    dw_log("NON-BLOCKING CONNECT after %d attempts\n", conn_try);
                    rv = 0;
                    break;
                } else {
                    close(clientSocket[thread_id]);
                    usleep(conn_retry_period_ms * 1000);
                }
            }

            if (conn_times)
                clock_gettime(CLOCK_MONOTONIC, &ts2);
            // check if connection succeeded
            if (rv != 0) {
                thr_data.conn_id = -1;
                fprintf(stderr, "Connection to %s:%d failed: %s\n", inet_ntoa((struct in_addr) {serveraddr.sin_addr.s_addr}), ntohs(serveraddr.sin_port), strerror(errno));
                unsigned long skip_pkts =
                    pkts_per_session - (pkt_i % pkts_per_session);
                printf("Fast-forwarding i by %lu pkts\n", skip_pkts);
                i_incr = skip_pkts;
                num_error += skip_pkts;
                goto skip;
            }

            if (conn_times)
                printf("conn_time: %ld us, req_id: %d, thr_id: %d, sess_id: %d\n",
                       (ts2.tv_sec-ts1.tv_sec)*1000000+(ts2.tv_nsec-ts1.tv_nsec)/1000,
                       pkt_i, thread_id, pkt_i / (int)pkts_per_session);

            /* spawn sender once connection is established */
            thr_data.conn_id = conn_alloc(clientSocket[thread_id], serveraddr, proto);
            check(thr_data.conn_id != -1, "conn_alloc() failed, consider increasing MAX_CONNS");

            // If the protocol is SSL, do the SSL handshake; else mark it READY
            if (proto == TLS) {
                extern SSL_CTX *client_ssl_ctx;  // we define this in main()
                if (conn_enable_ssl(thr_data.conn_id, client_ssl_ctx, 0) < 0) {
                    fprintf(stderr, "SSL handshake failed\n");
                    close(clientSocket[thread_id]);
                    conn_free(thr_data.conn_id);
                    return 0;
                }

                // retry handshake for up to 5 seconds in non-blocking mode
                int rv = 0;
                for (int hs_retry = 1; hs_retry <= 25; hs_retry++) {
                    rv = conn_do_ssl_handshake(thr_data.conn_id);
                    if (rv == 1) {
                        dw_log("SSL HANDSHAKE SUCCESSFUL after %d tries\n", hs_retry);
                        break;
                    } else if (rv == -1) {
                        fprintf(stderr, "SSL handshake error on conn_id=%d\n", thr_data.conn_id);
                        close(clientSocket[thread_id]);
                        conn_free(thr_data.conn_id);
                        return 0;
                    } else {
                        usleep(200 * 1000);
                    }
                }
                if (rv == 0) {
                    fprintf(stderr, "SSL handshake failed after 5 seconds\n");
                    close(clientSocket[thread_id]);
                    conn_free(thr_data.conn_id);
                    return 0;
                }
            } else
                conn_set_status_by_id(thr_data.conn_id, READY);

#ifdef DPDK_ENABLED
        spawn_sender:
#endif
            thr_data.first_pkt_id = pkt_i;
            dw_log("Spawning sender thread for sess_id=%d, first_pkt_id=%d\n", pkt_i / (int)pkts_per_session, pkt_i);
#ifdef DPDK_ENABLED
            if (use_dpdk && dpdk_tx_lcore != RTE_MAX_LCORE) {
                rte_eal_remote_launch(thread_sender_lcore, (void *)&thr_data, dpdk_tx_lcore);
            } else
#endif
            {
                sys_check(pthread_create(&sender[thread_id], NULL, thread_sender,
                                      (void *)&thr_data));
            }
        }

        /*---- Read the message from the server into the buffer ----*/
#ifdef DPDK_ENABLED
        if (use_dpdk) {
            conn_info_t *dpdk_conn = conn_get_by_id(thr_data.conn_id);
            uint16_t nb_rx;
            int got_dw = 0;
            while (!got_dw) {
                while ((nb_rx = rte_eth_rx_burst(dpdk_get_port(), 0, dpdk_conn->rx_mbufs, RX_BURST_SIZE)) == 0);
                for (uint16_t i = 0; i < nb_rx; i++) {
                    if (!dpdk_is_dw_packet(dpdk_conn->rx_mbufs[i])) {
                        rte_pktmbuf_free(dpdk_conn->rx_mbufs[i]);
                        continue;
                    }
                    got_dw = 1;
                    m = dpdk_get_payload_ptr(dpdk_conn->rx_mbufs[i]);
                    int rv = process_reply(m, thread_id);
                    if (rv == 1) { num_success++; i_incr = 1; }
                    else if (rv == -1) { num_error++; i_incr = 1; }
                    else { num_timedout++; i_incr = 1; }
                    rte_pktmbuf_free(dpdk_conn->rx_mbufs[i]);
                }
            }
            goto skip;
        }
#endif
        // TODO: support receive of variable reply-size requests
        conn_info_t *conn = conn_get_by_id(thr_data.conn_id);

        do {
            recv = conn_recv(conn);
            if (recv == 0) {
                printf("Error: cannot read received message\n");
                unsigned long skip_pkts =
                    pkts_per_session - (pkt_i % pkts_per_session);
                printf("Fast-forwarding i by %lu pkts\n", skip_pkts);
                num_error += skip_pkts;
                i_incr = skip_pkts;
                goto skip;
            }
            /* check if we're receiving a long REPLY */
            unsigned long msg_size = conn->curr_recv_buf - conn->curr_proc_buf;
            if (msg_size > sizeof(message_t)) {
                message_t *m = (message_t *)conn->curr_proc_buf;
                command_t *p_cmd = message_first_cmd(m);
                if (p_cmd->cmd == EOM && m->req_size > msg_size) {
                    /* long REPLY case */
                    command_t *p_next = cmd_bounded_next(p_cmd, message_end(m));
                    if (!p_next)
                        goto skip;
                    size_t diff = conn->curr_recv_buf - (unsigned char*)p_next;
                    m->req_size -= diff;
                    conn->curr_recv_buf -= diff;
                    conn->curr_recv_size += diff;
                    recv = -1; /* force repeatition since conn_recv() */
                }
            }
        } while (recv == -1);

        while ((m = conn_prepare_recv_message(conn))) {
            dw_log("thread_id: %d\n", thread_id);

#ifdef DW_DEBUG
            msg_log(m, "received message: ");
#endif

            int rv = process_reply(m, thread_id);
            if (rv == 1) { num_success++; i_incr = 1; }
            else if (rv == -1) { num_error++; i_incr = 1; }
            else { num_timedout++; i_incr = 1; }
        }

    skip:
        if ((pkt_i + i_incr) % pkts_per_session == 0) {
            int sess_id = pkt_i / pkts_per_session;
            dw_log("Session %d is over (after receive/skip of pkt %d), closing socket\n", sess_id, pkt_i);
            if (use_per_session_output) {
                int first_sess_pkt = pkt_i + i_incr - (pkts_per_session - 1);
                for (int j = 0; j < pkts_per_session; j++) {
                    int pkt_id = first_sess_pkt + j;
                    // if we abruptly terminated the session, the send timestamp
                    // of packets never sent will stay at 0
                    if (usecs_send[thread_id][idx(pkt_id)] != 0) {
                        output_result(usecs_send[thread_id][idx(pkt_id)], usecs_elapsed[thread_id][idx(pkt_id)], pkt_id, thread_id, sess_id); // calls the output function 
                        if (use_interactive_pso) fflush(stdout);
                    }
                }
                // make sure we reset the send timestamp and elapsed array to
                // zeros for the next session
                memset(&usecs_send[thread_id][0], 0, sizeof(usecs_send[thread_id][0]) * MAX_PKTS);
                memset(&usecs_elapsed[thread_id][0], 0, sizeof(usecs_send[thread_id][0]) * MAX_PKTS);
            }
            if (thr_data.conn_id != -1) {
                dw_log("Joining sender thread\n");
#ifdef DPDK_ENABLED
                if (use_dpdk && dpdk_tx_lcore != RTE_MAX_LCORE)
                    rte_eal_wait_lcore(dpdk_tx_lcore);
                else
#endif
                    pthread_join(sender[thread_id], NULL);

#ifdef DPDK_ENABLED
                if (!use_dpdk)
#endif
                    close(clientSocket[thread_id]);
                conn_free(thr_data.conn_id);
                thr_data.conn_id = -1;
            }
        }
        dw_log("end of while loop for Sent pkts - success: %d, error: %d, timeout: %d, thr_id: %d\n", num_success, num_error, num_timedout, thread_id);

    }

    if (!use_per_session_output) {
        for (int i = 0; i < num_pkts; i++) {
            int sess_id = i / pkts_per_session;
            output_result(usecs_send[thread_id][idx(i)], usecs_elapsed[thread_id][idx(i)], i, thread_id, sess_id); // calls the output function
        }
    }

    printf("Sent pkts - success: %d, error: %d, timeout: %d, thr_id: %d\n", num_success, num_error, num_timedout, thread_id);
    dw_log("Receiver thread terminating\n");
    return 0;
}

int script_parse(char *fname, struct argp_state *state);

enum argp_client_option_keys {
    HELP = 'h',
    USAGE = 0x100,
    NUM_PKTS = 'n',
    PERIOD = 'p',
    RATE = 'r',
    COMP_TIME = 'C',
    STORE_DATA = 'S',
    LOAD_DATA = 'L',
    STORE_OFFSET = 0x101,
    LOAD_OFFSET = 0x102,
    SKIP_CMD = 's',
    FORWARD_CMD = 'F',
    REPLY_CMD = 'R',
    SCRIPT_FILENAME = 'f',
    BIND_ADDR ='b',
    INTERACTIVE_PSO = 'i',
    OUTPUT_FILE = 'o',

    WAIT_SPIN = 0x200,
    RATE_STEP_SECS,
    SEND_REQUEST_SIZE,
    NO_DELAY,
    NUM_THREADS,
    NUM_SESSIONS,
    PER_SESSION_OUTPUT,
    TO_OPT_ARG,
    CONN_RETRY_NUM,
    CONN_RETRY_PERIOD,
    CONN_TIMES,
    CONN_NONBLOCK,
    STAG_SEND,
    SEED,

    SSL_CERT_FILE,
    SSL_KEY_FILE,
    SSL_CA_FILE,
    SSL_CIPHERS,
    SSL_CA_PATH,
    SSL_VERIFY,
    NANO_OUTPUT,
    DPDK_TX_CPU,
    DPDK_RX_CPU
};

static struct argp_option argp_client_options[] = {
    // long name, short name, value name, flag, description
    { "bind-addr",          BIND_ADDR,              "host[:port]|:port | dpdk://[iface|pci]",     0, "Set client bindname, bindport or a DPDK bind interface"},
    { "to",                 TO_OPT_ARG,             "[tcp|udp|ssl:[//]][host][:port] | dpdk://mac",        0, "Set distwalk target node address and protocol"},
    { "num-pkts",           NUM_PKTS,               "n|auto",                                     0, "Number of packets sent by each thread (across all sessions"},
    { "period",             PERIOD,                 "usec_spec",            0, "Inter-send period for each thread"},
    { "rate",               RATE,                   "npkt",                                       0, "Packet sending rate (in pkts per sec)"},
    { "wait-spin",          WAIT_SPIN,               0,                                           0, "Spin-wait till next message send time"},
    { "ws",                 WAIT_SPIN,               0,  OPTION_ALIAS },
    { "rate-step-secs",     RATE_STEP_SECS,         "sec",                                        0, "Duration of each rate-step"},
    { "rss",                RATE_STEP_SECS,         "n", OPTION_ALIAS},
    { "comp-time",          COMP_TIME,              "usec_spec",                                  0, "Add a COMPUTE command with the given exec time"},
    { "store-offset",       STORE_OFFSET,           "nbytes_spec",                                0, "Set default file offset for subseq. STOREs"},
    { "store-data",         STORE_DATA,             "[offset='['nbytes_spec']',][nosync,]size='['nbytes_spec']'[,dev=id]", 0, "Add a STORE command with the specified data payload size and optional device, offset and sync options"},
    { "load-offset",        LOAD_OFFSET,            "nbytes_spec",                                0, "Set default file offset for subsequent LOADs"},
    { "load-data",          LOAD_DATA,              "[offset='['nbytes_spec']',]size='['nbytes_spec']'[,dev=id]", 0, "Add a LOAD command with the given data payload size and optional device and offset options"},
    { "skip",               SKIP_CMD,               "n[,prob=val,every=m]",                       0, "Skip the next n commands with probability val in (0,1.0] (defaults to 1.0), every m requests (defaults to 1)"},
    { "forward",            FORWARD_CMD,            "ip:port[,ip:port,...][,timeout=usec][,retry=n][,nack=n]\n      [,branch]", 0, "Add a FORWARD command to the given ip:port list, specifying optional connection timeout, retries and number of required acks, and whether its a continued/branched multi-forward"},
    { "ps",                 SEND_REQUEST_SIZE,      "nbytes_spec",          0, "Set payload size of sent requests"},
    { "rs",                 REPLY_CMD,              "[dev=id,][sendfile,]nbytes_spec", OPTION_ARG_OPTIONAL, "Add a REPLY command, optionally specifying the payload size or other options"},
    { "num-threads",        NUM_THREADS,            "n",                                          0, "Number of threads dedicated to communication" },
    { "nt",                 NUM_THREADS,            "n", OPTION_ALIAS },
    { "num-sessions",       NUM_SESSIONS,           "n",                                          0, "Number of sessions each thread establishes with the (initial) distwalk node"},
    { "ns",                 NUM_SESSIONS,           "n", OPTION_ALIAS},      
    { "retry-num",          CONN_RETRY_NUM,         "n",                                          0, "Number of connection retries to the (initial) distwalk node in case of failure (defaults to 0)"},
    { "retry-period",       CONN_RETRY_PERIOD,      "msec",                                       0, "Interval between subsequent connection retries to the (initial) distwalk node"},
    { "conn-times",         CONN_TIMES,              0,                                           0, "Output also connect() times"},
    { "non-block",          CONN_NONBLOCK,           0,                                           0, "Set SOCK_NONBLOCK on connect()"},
    { "no-delay",           NO_DELAY,                "0|1",                                       0, "Set value of TCP_NODELAY socket option"},
    { "nd",                 NO_DELAY,                "0|1", OPTION_ALIAS },
    { "stag-send",          STAG_SEND,               0,                                           0, "Enable staggered send among sender threads"},
    { "pso",                PER_SESSION_OUTPUT,      0,                                           0, "Output response times at end of each session" },
    { "per-session-output", PER_SESSION_OUTPUT,      0, OPTION_ALIAS },
    { "i",                  INTERACTIVE_PSO,         0,                                           0, "Flush stdout at end of each session (only available with --per-session-output,--pso)" },
    { "interactive-pso",    INTERACTIVE_PSO,         0, OPTION_ALIAS },
    { "script-filename",    SCRIPT_FILENAME,         "file",                                      0, "Continue reading options from script file"},
    { "help",               HELP,                    0,                                           0, "Show this help message", 1 },
    { "usage",              USAGE,                   0,                                           0, "Show a short usage message", 1 },
    { "seed",               SEED,                    "n",                                         0, "Set initial seed for random number generator (defaults to time(NULL))"},
    { "ssl-cert",           SSL_CERT_FILE,           "file",                                      0, "Client SSL certificate file" },
    { "ssl-key",            SSL_KEY_FILE,            "file",                                      0, "Client SSL key file" },
    { "ssl-ca",             SSL_CA_FILE,             "file",                                      0, "Client SSL CA file" },
    { "ssl-ciphers",        SSL_CIPHERS,             "ciphers",                                   0, "Allowed SSL ciphers" },
    { "ssl-ca-path",        SSL_CA_PATH,             "dir",                                       0, "Client SSL CA path" },
    { "ssl-verify",         SSL_VERIFY,              0,                                           0, "Require server certificate verification" },
    { "nano",               NANO_OUTPUT,             0,                                           0, "Output response times in nanoseconds (default: microseconds)" },
    { "dpdk-tx-cpu",        DPDK_TX_CPU,             "N",                                         0, "CPU core for DPDK sender thread" },
    { "dpdk-rx-cpu",        DPDK_RX_CPU,             "N",                                         0, "CPU core for DPDK receiver thread" },
    { "output",             OUTPUT_FILE,             "[file,][sep=char,][header=bool,]",             0, "Output results to file; supported extensions are .csv and .txt" },
    { "output-file",        OUTPUT_FILE,             "[file,][sep=char,][header=bool,]",             OPTION_ALIAS },
    { 0 }
};

static error_t argp_client_parse_opt(int key, char *arg, struct argp_state *state) {
        /* Get the input argument from argp_parse, which we
        know is a pointer to our arguments structure. */
    struct argp_client_arguments *arguments = state->input;

    if (!ccmd) {
        ccmd = queue_alloc(100);
        check(ccmd != NULL, "queue_alloc() failed!");
    }

    switch(key) {
    case ARGP_KEY_INIT: // Default values
        strcpy(arguments->clienthostport, "0.0.0.0:0");
        strcpy(arguments->nodehostport, DEFAULT_ADDR ":" DEFAULT_PORT);

        arguments->num_sessions = 1;
        arguments->num_threads = 1;
        arguments->last_resp_size = pd_build_fixed(default_resp_size);

        arguments->reserved_fwd_replies = queue_alloc(100);
        check(arguments->reserved_fwd_replies != NULL, "queue_alloc() failed!");

        arguments->last_reserved_used = NULL;
        arguments->fwd_scope = 0;
        arguments->branching_degree = 0;
        arguments->curr_forward_begin = NULL;

        arguments->ssl_cert = NULL;
        arguments->ssl_key = NULL;
        arguments->ssl_ca = NULL;
        arguments->ssl_ciphers = NULL;
        arguments->ssl_ca_path = NULL;
        arguments->ssl_verify = 0;

        arguments->output_file = NULL;
        arguments->output_sep = ',';
        arguments->output_header = 0;
        break;
    case HELP:
        argp_state_help(state, state->out_stream, ARGP_HELP_STD_HELP);
        break;
    case USAGE:
        argp_state_help(state, state->out_stream, ARGP_HELP_USAGE | ARGP_HELP_EXIT_OK);
        break;
    case BIND_ADDR:
        check(strlen(arg) < MAX_HOSTPORT_STRLEN, "Too long host:port argument to %c option", BIND_ADDR);
        addr_proto_parse(arg, arguments->clienthostport, &(proto_t){TCP}); // strip protocol prefix for DPDK
        break;
    case TO_OPT_ARG:
        check(strlen(arg) < MAX_HOSTPORT_STRLEN, "Too long host:port argument to --to option");
        addr_proto_parse(arg, arguments->nodehostport, &proto);
        break;
    case NUM_PKTS:
        if (strcmp(arg, "auto") == 0)
            num_pkts = 0;
        else {
            double val;
            if (sscanf_unit(arg, "%lf", &val, 0) != 1) {
                fprintf(stderr, "Wrong argument to -n option: %s\n", arg);
                exit(EXIT_FAILURE);
            }
            num_pkts = (long) val;
        }
        break;
    case PERIOD:
        pd_cleanup(&send_period_us_pd);
        check(pd_parse_time(&send_period_us_pd, arg), "Wrong period specification");
        break;
    case RATE:
        pd_cleanup(&send_rate_pd);
        check(pd_parse(&send_rate_pd, arg), "Wrong rate specification");
        double rate = pd_sample(&send_rate_pd);
        check(rate > 0.0);
        pd_cleanup(&send_period_us_pd);
        send_period_us_pd = pd_build_fixed(1000000.0 / rate);
        break;
    case WAIT_SPIN:
        use_wait_spinning = 1;
        break;
    case NANO_OUTPUT:
        use_nano = 1;
        break;
    case RATE_STEP_SECS:
        ramp_step_secs = atoi(arg);
        break;
    case COMP_TIME: {
        pd_spec_t val;
        check(pd_parse_time(&val, arg), "Wrong computation time specification");
        ccmd_add(ccmd, COMPUTE, &val);
        break; }
    case LOAD_OFFSET: {
        pd_cleanup(&load_offset_pd);
        check(pd_parse_bytes(&load_offset_pd, arg), "Wrong load-offset specification");
        break; }
    case STORE_OFFSET: {
        pd_cleanup(&store_offset_pd);
        check(pd_parse_bytes(&store_offset_pd, arg), "Wrong store-offset specification");
        break; }
    case STORE_DATA: {
        // lazy parsing of pd_val to avoid tracking allocations
        char *val_tok = NULL;
        char *off_tok = NULL;

        uint8_t sync = 1;
        uint8_t dev_id = 0; // default device id is 0
        do {
            if (strncmp(arg, "nosync", 6) == 0) {
                arg += 6;
                sync = 0;
            } else if (strncmp(arg, "sync", 4) == 0) {
                arg += 4;
                sync = 1;
            } else if (strncmp(arg, "offset=[", 8) == 0) {
                arg += 8;
                char *tok = strsep(&arg, "]");
                check(arg != NULL, "Missing closing ] bracket in %s", arg);
                off_tok = tok;
            } else if (strncmp(arg, "size=[", 6) == 0) {
                arg += 6;
                char *tok = strsep(&arg, "]");
                check(arg != NULL, "Missing closing ] bracket in %s", arg);
                val_tok = tok;
            } else if (strncmp(arg, "dev=", 4) == 0) {
                arg += 4;
                char *tok = strsep(&arg, ",");
                dev_id = atoi(tok);
                check((dev_id >= 0), "Device id in dev= needs to be a positive integer");
            } else {
                val_tok = strsep(&arg, ",");
            }
            if (arg != NULL && *arg == ',')
                arg++;
        } while (arg != NULL && *arg != '\0');

        pd_spec_t val = pd_build_none();
        check(val_tok != NULL && pd_parse_bytes(&val, val_tok) && !pd_is_none(&val), "Wrong store size specification");

        pd_spec_t off;
        if (off_tok != NULL) {
            check(pd_parse_bytes(&off, off_tok), "Wrong store offset specification");
        } else {
            // copy so ownership matches other branch
            off = pd_dup(&store_offset_pd);
        }

        ccmd_add(ccmd, STORE, &val);
        ccmd_last(ccmd)->pd_val2 = off;
        ccmd_last(ccmd)->store.wait_sync = sync;
        ccmd_last(ccmd)->store.dev_id = dev_id;
        break; }
    case LOAD_DATA: {
        // lazy parsing of pd_val to avoid tracking allocations
        char *val_tok = NULL;
        char *off_tok = NULL;

        uint8_t dev_id = 0; // default device id is 0
        do {
            if (strncmp(arg, "size=[", 6) == 0) {
                arg += 6;
                char *tok = strsep(&arg, "]");
                check(arg != NULL, "Missing closing ] bracket in %s", arg);
                val_tok = tok;
            } else if (strncmp(arg, "offset=[", 8) == 0) {
                arg += 8;
                char *tok = strsep(&arg, "]");
                check(arg != NULL, "Missing closing ] bracket in %s", arg);
                off_tok = tok;
            } else if (strncmp(arg, "dev=", 4) == 0) {
                arg += 4;
                char *tok = strsep(&arg, ",");
                dev_id = atoi(tok);
                check((dev_id >= 0), "Device id in dev= needs to be a non-negative integer");
            } else {
                dw_log("ARG: %s\n", arg);
                val_tok = strsep(&arg, ",");
            }
            if (arg != NULL && *arg == ',')
                arg++;
        } while (arg != NULL && *arg != '\0');

        pd_spec_t val = pd_build_none();
        check(val_tok != NULL && pd_parse_bytes(&val, val_tok) && !pd_is_none(&val), "Wrong load size specification");

        pd_spec_t off;
        if (off_tok != NULL) {
            check(pd_parse_bytes(&off, off_tok), "Wrong load offset specification");
        } else {
            // copy so ownership matches other branch
            off = pd_dup(&load_offset_pd);
        }

        ccmd_add(ccmd, LOAD, &val);
        ccmd_last(ccmd)->pd_val2 = off;
        ccmd_last(ccmd)->load.dev_id = dev_id;
        break; }
    case SKIP_CMD: {
        pd_spec_t val = pd_build_fixed(1.0);
        int n_skip = -1;
        int n_every = 1;
        char *tok;
        while ((tok = strsep(&arg, ",")) != NULL) {
            if (sscanf(tok, "%d", &n_skip) == 1)
                check(n_skip >=1, "arg to --skip must be a positive integer");
            else if (sscanf(tok, "prob=%lf", &val.val) == 1)
                check(val.val >= 0.0 && val.val <= 1.0, "prob= in --skip needs a value >= 0 and <= 1.0\n");
            else if (sscanf(tok, "every=%d", &n_every) == 1)
                check(n_every >= 1, "every= in --skip needs a value >= 1\n");
            else {
                fprintf(stderr, "Wrong syntax for --skip args\n");
                exit(EXIT_FAILURE);
            }
        }
        check(n_skip != -1, "--skip needs a positive integer as arg\n");
        ccmd_add(ccmd, PSKIP, &val);
        ccmd_last(ccmd)->n_skip = n_skip;
        ccmd_last(ccmd)->n_every = n_every;
        break; }
    case FORWARD_CMD: {
        if (arguments->branching_degree > 0 && ccmd_last(ccmd)->cmd != REPLY) { // automatically close previous fwd branch
            pd_spec_t reply_val = pd_build_fixed(queue_node_key(queue_tail(arguments->reserved_fwd_replies)));

            ccmd_add(ccmd, REPLY, &reply_val);
            queue_dequeue_tail(arguments->reserved_fwd_replies);
        }

        struct sockaddr_in fwd_addr;
        pd_spec_t fwd_val = pd_build_fixed(default_resp_size);

        double timeout_us = 10000000;
        int retry_num = 0;
        int nack = -1;
        int branched = 0;

        int multi_fwds = 0;
        char* tok;
        ccmd_node_t* fwd_itr_start = NULL;
        while ((tok = strsep(&arg, ",")) != NULL) {
            if (sscanf(tok, "retry=%d", &retry_num) == 1
                || sscanf(tok, "retries=%d", &retry_num) == 1)
                continue;
            if (sscanf_unit(tok, "timeout=%lf", &timeout_us, 1) == 1)
                continue;
            if (sscanf(tok, "nack=%d", &nack) == 1)
                continue;
            if (strncmp(tok, "branch", 6) == 0) {
                branched = 1;
                arguments->branching_degree++;
                continue;
            }
            char fwdhostport[MAX_HOSTPORT_STRLEN];
            proto_t fwd_proto = TCP;

            addr_proto_parse(tok, fwdhostport, &fwd_proto);

            ccmd_add(ccmd, FORWARD_BEGIN, &fwd_val); // may need to be changed to FORWARD_CONTINUE later

            if (multi_fwds == 0 && arguments->branching_degree == 0) // update begin position to current context
                arguments->curr_forward_begin = ccmd_last(ccmd);
            if (multi_fwds == 0) // keep track of the first forward operation in this subcontext
                fwd_itr_start = ccmd_last(ccmd);

            ccmd_last(ccmd)->fwd.on_fail_skip = 1;
            ccmd_last(ccmd)->fwd.proto = fwd_proto;

            if (fwd_proto == DPDK) {
                unsigned int mac[6];
                int n = sscanf(fwdhostport, "%x:%x:%x:%x:%x:%x",
                               &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]);
                check(n == 6, "Invalid MAC address for DPDK forward: %s", fwdhostport);
                for (int j = 0; j < 6; j++)
                    ccmd_last(ccmd)->fwd.fwd_addr[j] = (uint8_t)mac[j];
            } else {
                addr_parse(fwdhostport, &fwd_addr);
                ccmd_last(ccmd)->fwd.fwd_port = fwd_addr.sin_port;
                ccmd_last(ccmd)->fwd.fwd_host = fwd_addr.sin_addr.s_addr;
            }
            // TODO: customize forward pkt size

            multi_fwds++;
        }
        if (nack <= 0 || (!branched && nack > multi_fwds))
            nack = multi_fwds;

        if (!branched) {
            arguments->branching_degree = 0;
            arguments->curr_forward_begin = fwd_itr_start;
        }


        // Update dynamic params (i.e., inputted by user at run-time) for FORWARD_BEGIN onl
        if (arguments->branching_degree <= 1) {
            arguments->curr_forward_begin->fwd.n_ack += nack;
            arguments->curr_forward_begin->fwd.timeout = (int) timeout_us;
            arguments->curr_forward_begin->fwd.retries = retry_num;
            arguments->curr_forward_begin->fwd.branched = branched;
        }

        ccmd_node_t* fwd_itr = fwd_itr_start;
        if (fwd_itr_start == arguments->curr_forward_begin)
            fwd_itr = fwd_itr->next;

        for(; fwd_itr != NULL; fwd_itr = fwd_itr->next) {           
            fwd_itr->cmd = FORWARD_CONTINUE;

            fwd_itr->fwd.timeout = -1;
            fwd_itr->fwd.retries = -1;
            fwd_itr->fwd.branched = branched;  // Only parameter to be considered in a FORWARD_CONTINUE
            fwd_itr->fwd.n_ack = 0;
        }

        // Reserve a forward reply command
        queue_enqueue(arguments->reserved_fwd_replies, default_resp_size, (data_t) NULL);

        arguments->fwd_scope++;
        break; }
    case SEND_REQUEST_SIZE:
        pd_cleanup(&send_pkt_size_pd);
        check(pd_parse_bytes(&send_pkt_size_pd, arg), "Wrong send request size specification");
        
        check(send_pkt_size_pd.val >= MIN_SEND_SIZE, "Too small send request size, minimum is %lu", MIN_SEND_SIZE);
        check(send_pkt_size_pd.val + TCPIP_HEADERS_SIZE <= BUF_SIZE, "Too big send request size, maximum is %d", BUF_SIZE);
        break;
    case REPLY_CMD: {
        // lazy parsing of val to avoid tracking allocations
        char *val_tok = NULL;

        reply_mode_t reply_mode = REPLY_MODE_NORMAL;
        int dev_id = 0; // default device id is 0

        if (arg != NULL) {
            do {
                char *tok = strsep(&arg, ",");

                if (strncmp(tok, "dev=", 4) == 0) {
                    dev_id = atoi(tok+4);
                    check((dev_id >= 0), "Device id in dev= needs to be a positive integer");

                } else if (strncmp(tok, "sendfile", 8) == 0) {
#ifdef DPDK_ENABLED
                    if (proto == DPDK) {
                        fprintf(stderr, "Error: sendfile is not supported with DPDK\n");
                        exit(1);
                    }
#endif
                    reply_mode = REPLY_MODE_SENDFILE;

                } else {
                    val_tok = tok;
                }

            } while (arg != NULL && *arg != '\0');
        }

        pd_spec_t val;
        if (val_tok != NULL) {
            check(pd_parse_bytes(&val, val_tok), "Wrong response size specification");
        } else {
            val = pd_build_fixed(default_resp_size);
        }

        // Clamp limits on response size
        val.min = (val.min < MIN_REPLY_SIZE)? MIN_REPLY_SIZE : val.min;
        val.max = (val.max > BUF_SIZE)? BUF_SIZE : val.max;

        if (queue_size(ccmd) <= 0) { // edge-case
            ccmd_add(ccmd, REPLY, &val);
            ccmd_last(ccmd)->resp.mode = reply_mode;
            ccmd_last(ccmd)->resp.dev_id = dev_id;
            break;
        }

        if (arguments->fwd_scope <= 0) {
            if (ccmd_last(ccmd)->cmd == REPLY && ccmd_last(ccmd) != arguments->last_reserved_used)  {// update last chained reply
                pd_spec_t *pd_val = &ccmd_last(ccmd)->pd_val;
                pd_cleanup(pd_val);
                *pd_val = val;
            } else {// intra-chain reply
                ccmd_add(ccmd, REPLY, &val);
                ccmd_last(ccmd)->resp.mode = reply_mode;
                ccmd_last(ccmd)->resp.dev_id = dev_id;
            }
            break;
        }

        // Discard last reserved reply and use updated resp size
        queue_dequeue_tail(arguments->reserved_fwd_replies);
        ccmd_add(ccmd, REPLY, &val);
        ccmd_last(ccmd)->resp.mode = reply_mode;
        ccmd_last(ccmd)->resp.dev_id = dev_id;
        arguments->last_reserved_used = ccmd_last(ccmd);
        arguments->fwd_scope--;
        break; }
    case NUM_THREADS:
        arguments->num_threads = atoi(arg);
        check(arguments->num_threads >= 1 && arguments->num_threads <= MAX_THREADS);
        break;
    case SEED:
        seed = atoi(arg);
        break;
    case NUM_SESSIONS:
        arguments->num_sessions = atoi(arg);
        check(arguments->num_sessions >= 1);
        break;
    case CONN_RETRY_NUM:
        conn_retry_num = atoi(arg);
        check(conn_retry_num >= 0);
        break;
    case CONN_RETRY_PERIOD:
        conn_retry_period_ms = atoi(arg);
        check(conn_retry_period_ms >= 200);
        break;
    case CONN_TIMES:
        conn_times = 1;
        break;
    case CONN_NONBLOCK:
        conn_nonblock = 1;
        break;
    case STAG_SEND:
        staggered_send = 1;
        break;
    case PER_SESSION_OUTPUT:
        use_per_session_output = 1;
        break;
    case INTERACTIVE_PSO:
        use_interactive_pso = 1;
        break;
    case OUTPUT_FILE: {
        char *token;
        char *output_arg = arg;
        char *ext; // extension of the file => to get the format
        char *sep = ",";
        bool header_set = false;

        while ((token = strsep(&output_arg, ",")) != NULL) {
            if (strncmp(token, "sep=", 4) == 0) {
                sep = token + 4;
                if (*sep == '\'' || *sep == '"')
                    sep++;

                check(*sep != '\0', "Missing separator char in sep= option of --output argument; verify that the separator is inside '' or \" \". ");
                arguments->output_sep = *sep;
            } else if (strncmp(token, "header=", 7) == 0) {
                header_set = true;
                char *header_val = token + 7;
                if (strcmp(header_val, "true") == 0 || strcmp(header_val, "1") == 0)
                    arguments->output_header = 1;
                else if (strcmp(header_val, "false") == 0 || strcmp(header_val, "0") == 0)
                    arguments->output_header = 0;
                else
                    check(0, "Wrong value for header= option in --output argument: %s. Use true/false or 1/0.", header_val);
            } else {
                arguments->output_file = token;
                check(arguments->output_file != NULL && arguments->output_file[0] != '\0', "Missing file name in --output argument");
                // for now there are only csv and txt formats, but in the future, other format can be added
                ext = strrchr(arguments->output_file, '.');
                if (ext != NULL && strcmp(ext, ".csv") == 0)
                    arguments->output_format = OUTPUT_FORMAT_CSV;
                else if (ext != NULL && strcmp(ext, ".txt") == 0) 
                    arguments->output_format = OUTPUT_FORMAT_TXT;
                else
                    check(0, "Unknown output file extension in --output argument: %s. Use .csv or .txt.", arguments->output_file);
            }
        }
        if (arguments->output_format == OUTPUT_FORMAT_TXT)
            check(*sep != '_' && *sep != ':',"separators like _ or : can't be used for txt format");

        if (arguments->output_format == OUTPUT_FORMAT_CSV)
            check(*sep != '_' , "separators like _ can't be used for csv format");

        if (header_set && arguments->output_format != OUTPUT_FORMAT_CSV)
            check(0, "The header= option in --output argument is only available for csv output format");

        break;
    }
    case SCRIPT_FILENAME:
        check(script_parse(arg, state) == 0, "Wrong syntax in script %s\n", arg);
        break;
    case NO_DELAY:
        no_delay = atoi(arg);
        check(no_delay == 0 || no_delay == 1);
        break;
    case SSL_CERT_FILE:
        arguments->ssl_cert = arg;
        break;
    case SSL_KEY_FILE:
        arguments->ssl_key = arg;
        break;
    case SSL_CA_FILE:
        arguments->ssl_ca = arg;
        break;
    case SSL_CIPHERS:
        arguments->ssl_ciphers = arg;
        break;
    case SSL_CA_PATH:
        arguments->ssl_ca_path = arg;
        break;
    case SSL_VERIFY:
        arguments->ssl_verify = 1;
        break;
    case DPDK_TX_CPU:
        arguments->dpdk_tx_cpu = atoi(arg);
        break;
    case DPDK_RX_CPU:
        arguments->dpdk_rx_cpu = atoi(arg);
        break;
    case ARGP_KEY_END: // post-parsing validity checks
        if (proto != DPDK) { // skip host and port parsing for DPDK
            addr_parse(arguments->clienthostport, &myaddr);
            addr_parse(arguments->nodehostport, &serveraddr);
        }

        if (send_rate_pd.prob != FIXED && ramp_step_secs == 0) {
            ccmd_destroy(&ccmd);
            argp_failure(state, 1, 0, "A non-fixed rate specification needs --rate-step-secs");
        }

        if (ramp_step_secs != 0 && num_pkts == 0) {
            int num_rates = pd_len(&send_rate_pd);
            if (num_rates == -1) {
                ccmd_destroy(&ccmd);
                argp_failure(state, 1, 0, "Wrong rate specification with --num-pkts=auto");
            }
            double avg_rate = pd_avg(&send_rate_pd);
            num_pkts = avg_rate * num_rates * ramp_step_secs;
        }

        num_pkts = (num_pkts + arguments->num_sessions - 1) / arguments->num_sessions * arguments->num_sessions;
        pkts_per_session = num_pkts / arguments->num_sessions;
        if (num_pkts > MAX_PKTS || (use_per_session_output && pkts_per_session > MAX_PKTS)) {
            ccmd_destroy(&ccmd);
            argp_failure(state, 1, 0, "num_pkts: %ld > MAX_PKTS: %d, Overflow!", num_pkts, MAX_PKTS);
        }

        // Exhaust remaining deferred replies
        while(queue_size(arguments->reserved_fwd_replies) > 0 && arguments->fwd_scope > 0) {
            pd_spec_t val = pd_build_fixed(queue_node_key(queue_tail(arguments->reserved_fwd_replies)));
            ccmd_add(ccmd, REPLY, &val);

            queue_dequeue_tail(arguments->reserved_fwd_replies);
            arguments->last_reserved_used = ccmd_last(ccmd);
            arguments->fwd_scope--;
        }

        check(queue_size(arguments->reserved_fwd_replies) == 0);
        queue_free(arguments->reserved_fwd_replies);

        if (ccmd_last(ccmd) == arguments->last_reserved_used || ccmd_last(ccmd)->cmd != REPLY) { // edge-case (TODO: eventually this must be removed)
            ccmd_add(ccmd, REPLY, &arguments->last_resp_size);
        }
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }

    return 0;
}

static char** script_parse_argv = NULL;
static int script_parse_argc = 0;

int script_parse(char *fname, struct argp_state *state) {
    FILE *f = fopen(fname, "r");
    check(f != NULL, "Could not open script file: %s\n", fname);
    int size = 0;
    int argc = 0;
    char **argv = NULL;

    while (!feof(f)) {
        static char line[1024];
        char *s = fgets(line, sizeof(line), f);
        if (s == NULL)
            break;
        char *tok;
        while ((tok = strsep(&s, " -\n")) != NULL) {
            if (strlen(tok) > 0) {
                // comment, ignore till end of line
                if (tok[0] == '#')
                    break;
                if (argc == size) {
                    size += 4;
                    argv = realloc(argv, sizeof(char*) * size);
                    check(argv != NULL, "realloc() failed: %s\n", strerror(errno));
                }
                argv[argc++] = strdup(tok);
            }
        }
    }

    fclose(f);

    for (int i=0; i<argc-1; i++) {
        // Find the option for the current input argument 
        int j = 0;
        while (argp_client_options[j].name != 0) {
            if (strncmp(argv[i], argp_client_options[j].name, strlen(argp_client_options[j].name)) == 0 || // (long) name compare 
                 (argv[i][1] == '\0' && argv[i][0] == argp_client_options[j].key)) { // short name/key compare
                argp_client_parse_opt(argp_client_options[j].key, argv[i+1], state);

                if (argp_client_options[j].arg)
                    i++;
                break;
            }
            j++;
        }
    }

    script_parse_argv = argv;
    script_parse_argc = argc;
    return 0;
}

void script_parse_cleanup() {
    if (script_parse_argv != NULL) {
        for (int i=0; i<script_parse_argc; i++) {
            free(script_parse_argv[i]);
        }
        free(script_parse_argv);
    }
}

// csv output, there is just the values separated with a separator 
void csv_output(FILE *out_f, long send_time, long elapsed_time, int req_id, int thread_id, int session_id) {
    if (input_args.output_header == 1) {
        fprintf(out_f, use_nano
        ? "t(ns)%celapsed(ns)%creq_id%cthr_id%csess_id\n" 
        : "t(us)%celapsed(us)%creq_id%cthr_id%csess_id\n", 
            input_args.output_sep, input_args.output_sep, input_args.output_sep, input_args.output_sep);
        input_args.output_header = 0; // only print header once
    }
    fprintf(out_f, "%ld%c%ld%c%d%c%d%c%d\n", 
        send_time, input_args.output_sep, 
        elapsed_time, input_args.output_sep, 
        req_id, input_args.output_sep, 
        thread_id, input_args.output_sep, 
        session_id);
}

// output in the terminal, default output
void cli_output(FILE *out_f, long send_time, long elapsed_time, int req_id, int thread_id, int session_id) {
    fprintf(out_f, use_nano
        ? "t: %ld ns, elapsed: %ld ns, req_id: %d, thr_id: %d, sess_id: %d\n" 
        : "t: %ld us, elapsed: %ld us, req_id: %d, thr_id: %d, sess_id: %d\n", 
        send_time, elapsed_time, req_id, thread_id, session_id);
}
//txt output, the same output as in the terminal but separated with a separator
void txt_output(FILE *out_f, long send_time, long elapsed_time, int req_id, int thread_id, int session_id) {
    fprintf(out_f, "t:%ld%celapsed:%ld%creq_id:%d%cthr_id:%d%csess_id:%d\n",
            send_time, input_args.output_sep,
            elapsed_time, input_args.output_sep,
            req_id, input_args.output_sep,
            thread_id, input_args.output_sep,
            session_id);
}

// is called for every output and will call the correct output format (other output formats can be added later)
void output_result(long send_time, long elapsed_time, int req_id, int thread_id, int session_id) {
    if (output_fp == NULL) {
        cli_output(stdout, send_time, elapsed_time, req_id, thread_id, session_id);
        return;
    }

    switch (input_args.output_format) {
        case OUTPUT_FORMAT_TXT:
            txt_output(output_fp, send_time, elapsed_time, req_id, thread_id, session_id);
            break;
        case OUTPUT_FORMAT_CSV:
            csv_output(output_fp, send_time, elapsed_time, req_id, thread_id, session_id);
            break;
        default:
            check(0, "Unknown output format: %d", input_args.output_format);
    }
}

int main(int argc, char *argv[]) {
    static struct argp argp = { argp_client_options, argp_client_parse_opt, 0, "Distwalk Client -- the client program"
        "\vThe *_spec syntax denotes values that can be specified as constant (value[k|m|M|G][s|b]), drawn from a probabilistic distribution with optional truncation (unif|exp|norm|lognorm|gamma:avg-val[,min=a][,max=b]), generated from a sequence (aseq|gseq:min=a,max=b[,step=s-val]) or read from a CSV file (file:file-name[,sep=sep-char][,col=col-val][,unit=]).\n"
        "\vPacket sizes are in bytes and do not consider headers added on lower network levels (TCP+IP+Ethernet = 66 bytes)\n\n"
    };
    check(signal(SIGTERM, SIG_IGN) != SIG_ERR);
    sys_check(prctl(PR_GET_NAME, thread_name, NULL, NULL, NULL));

    conn_init();
    req_init();

    input_args.dpdk_tx_cpu = -1;
    input_args.dpdk_rx_cpu = -1;

    argp_parse(&argp, argc, argv, ARGP_NO_HELP, 0, &input_args);

#ifdef DPDK_ENABLED
    if (proto == DPDK) {
        const char *spec = input_args.clienthostport;
        int is_pci = (strlen(spec) >= 10 && spec[4] == ':' && spec[7] == ':');

        // build core list
        int dpdk_core_list[2];
        int dpdk_num_cores = 0;
        dpdk_core_list[dpdk_num_cores++] = input_args.dpdk_rx_cpu >= 0
            ? input_args.dpdk_rx_cpu : 0;
        if (input_args.dpdk_tx_cpu >= 0 &&
            input_args.dpdk_tx_cpu != dpdk_core_list[0])
            dpdk_core_list[dpdk_num_cores++] = input_args.dpdk_tx_cpu;

        dpdk_config_t config = {
            .iface = is_pci ? NULL : spec,
            .pci = is_pci ? spec : NULL,
            .core_list = dpdk_core_list,
            .num_cores = dpdk_num_cores,
            .num_queues = 1,
        };
        check(dpdk_init(&config) >= 0, "dpdk_init() failed");

        // we store the lcore_id to launch the sender thread on it
        if (dpdk_num_cores > 1) {
            unsigned lcore_id;
            RTE_LCORE_FOREACH_WORKER(lcore_id) {
                dpdk_tx_lcore = lcore_id;
                break;
            }
        }

        use_dpdk = 1;
        use_wait_spinning = 1;
        input_args.num_sessions = 1;
        pkts_per_session = num_pkts;

        // Destination MAC address parsing
        unsigned int mac[6];
        int n = sscanf(input_args.nodehostport, "%x:%x:%x:%x:%x:%x",
                       &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]);
        check(n == 6, "Invalid MAC address: %s", input_args.nodehostport);
        for (int i = 0; i < 6; i++)
            dpdk_dest_mac[i] = (uint8_t)mac[i];
    }
#else
    if (proto == DPDK) {
        fprintf(stderr, "Error: DPDK requested but binary compiled without USE_DPDK=1\n");
        exit(EXIT_FAILURE);
    }
#endif

    // If --to ssl://..., then proto == TLS. Setup the SSL context accordingly:
    if (proto == TLS) {
        conn_nonblock = 1;  // match the old behavior of forcing non-block if SSL

        SSL_library_init();
        SSL_load_error_strings();
        OpenSSL_add_all_algorithms();

        client_ssl_ctx = SSL_CTX_new(TLS_client_method());
        if (!client_ssl_ctx) {
            fprintf(stderr, "Error: cannot create SSL context\n");
            exit(EXIT_FAILURE);
        }
        if (input_args.ssl_ca && input_args.ssl_ca[0]) {
            if (!SSL_CTX_load_verify_locations(client_ssl_ctx, input_args.ssl_ca, NULL)) {
                fprintf(stderr, "Error: cannot load CA file '%s'\n", input_args.ssl_ca);
                exit(EXIT_FAILURE);
            }
        }
        if (input_args.ssl_ca_path && input_args.ssl_ca_path[0]) {
            if (!SSL_CTX_load_verify_locations(client_ssl_ctx, NULL, input_args.ssl_ca_path)) {
                fprintf(stderr, "Error: cannot load CA path '%s'\n", input_args.ssl_ca_path);
                exit(EXIT_FAILURE);
            }
        }
        if (input_args.ssl_cert && input_args.ssl_cert[0]) {
            if (SSL_CTX_use_certificate_file(client_ssl_ctx, input_args.ssl_cert, SSL_FILETYPE_PEM) <= 0) {
                fprintf(stderr, "Error: cannot load cert file '%s'\n", input_args.ssl_cert);
                exit(EXIT_FAILURE);
            }
        }
        if (input_args.ssl_key && input_args.ssl_key[0]) {
            if (SSL_CTX_use_PrivateKey_file(client_ssl_ctx, input_args.ssl_key, SSL_FILETYPE_PEM) <= 0) {
                fprintf(stderr, "Error: cannot load key file '%s'\n", input_args.ssl_key);
                exit(EXIT_FAILURE);
            }
        }
        if (input_args.ssl_ciphers && input_args.ssl_ciphers[0]) {
            if (!SSL_CTX_set_cipher_list(client_ssl_ctx, input_args.ssl_ciphers)) {
                fprintf(stderr, "Error: cannot set the desired SSL ciphers '%s'\n", input_args.ssl_ciphers);
                exit(EXIT_FAILURE);
            }
        }
        if (input_args.ssl_verify) {
            SSL_CTX_set_verify(client_ssl_ctx, SSL_VERIFY_PEER, NULL);
            SSL_CTX_set_verify_depth(client_ssl_ctx, 100);
        }
    }

    if (input_args.output_file != NULL) {
        output_fp = fopen(input_args.output_file, "w");
        check(output_fp != NULL, "Could not open output file %s: %s", input_args.output_file, strerror(errno));
    }

    if (seed == -1)
        seed = time(NULL);
    
    // will be printed everytime in the terminal 
    printf("Configuration:\n");
    printf("  clienthost=%s\n", input_args.clienthostport);
    printf("  serverhost=%s\n", input_args.nodehostport);
    printf("  num_threads: %d\n", input_args.num_threads);
    printf("  num_pkts=%lu\n", num_pkts);
    printf("  period=%sus\n", pd_str(&send_period_us_pd));
    printf("  waitspin=%d\n", use_wait_spinning);
    printf("  rate=%s\n", pd_str(&send_rate_pd));
    printf("  rate_step_secs=%d\n", ramp_step_secs);
    printf("  pkt_size=%s (+%d for headers)\n", pd_str(&send_pkt_size_pd),
           TCPIP_HEADERS_SIZE);
    printf("  resp_size=%s (+%d with headers)\n", pd_str(&ccmd_last(ccmd)->pd_val),
           TCPIP_HEADERS_SIZE);
    printf("  min packet size due to header: send=%lu, reply=%lu\n",
           MIN_SEND_SIZE, MIN_REPLY_SIZE);
    printf("  max packet size: %d\n", BUF_SIZE);
    printf("  no_delay: %d\n", no_delay);
    printf("  num_sessions: %d\n", input_args.num_sessions);
    printf("  use_per_session_output: %d\n", use_per_session_output);
    printf("  num_conn_retries: %d (retry_period: %d ms)\n", conn_retry_num, conn_retry_period_ms);
    printf("  seed: %d\n", seed);
    if (input_args.output_file != NULL) {
        printf("  output_file: %s, format=%s, header=%d",
               input_args.output_file,
               input_args.output_format == OUTPUT_FORMAT_CSV ? "csv" : "txt",
               input_args.output_header);

        printf(", sep='%c'", input_args.output_sep);
        printf("\n");
    }

    printf("  request template: ");  ccmd_log(ccmd);

    if (proto == TLS) {
        printf("  SSL/TLS is enabled.\n");
        if (input_args.ssl_ca && input_args.ssl_ca[0])      printf("  ssl_ca: %s\n", input_args.ssl_ca);
        if (input_args.ssl_cert && input_args.ssl_cert[0])  printf("  ssl_cert: %s\n", input_args.ssl_cert);
        if (input_args.ssl_key && input_args.ssl_key[0])    printf("  ssl_key: %s\n", input_args.ssl_key);
        if (input_args.ssl_ciphers && input_args.ssl_ciphers[0]) printf("  ssl_ciphers: %s\n", input_args.ssl_ciphers);
        if (input_args.ssl_ca_path && input_args.ssl_ca_path[0])
            printf("  ssl_ca_path: %s\n", input_args.ssl_ca_path);
    }

    for (int i = 0; i < MAX_THREADS; i++) {
        clientSocket[i] = -1;
        if (i < input_args.num_threads) {
            check(usecs_send[i] = malloc(sizeof(usecs_send[0][0]) * MAX_PKTS));
            check(usecs_elapsed[i] = malloc(sizeof(usecs_send[0][0]) * MAX_PKTS));
        } else {
            usecs_send[i] = NULL;
            usecs_elapsed[i] = NULL;
        }
    }

    // Remember in ts_start the abs start time of the experiment
    clock_gettime(clk_id, &ts_start);

    // Run
    if (input_args.num_threads == 1) {
        thread_receiver((void*) (unsigned long) 0);
    } else {
        // Init worker threads
        for (int i = 0; i < input_args.num_threads; i++) {
            sys_check(pthread_create(&receiver[i], NULL, thread_receiver, (void *)(unsigned long) i));
        }

        for (int i = 0; i < input_args.num_threads; i++)
            pthread_join(receiver[i], NULL);

        dw_log("Joined sender and receiver threads, exiting\n");
    }

    for (int i = 0; i < input_args.num_threads; i++) {
        free(usecs_send[i]);
        free(usecs_elapsed[i]);
    }
    
    ccmd_destroy(&ccmd);

    // cleanup the client SSL context if we created one
    if (client_ssl_ctx) {
        SSL_CTX_free(client_ssl_ctx);
        client_ssl_ctx = NULL;
    }

#ifdef DPDK_ENABLED
    if (use_dpdk) {
        dpdk_cleanup();
    }
#endif

    if(output_fp != NULL) {
        fclose(output_fp);
        output_fp = NULL;
    }

    // cleanup global distributions
    pd_cleanup(&send_pkt_size_pd);
    pd_cleanup(&send_period_us_pd);
    pd_cleanup(&send_rate_pd);
    pd_cleanup(&load_offset_pd);
    pd_cleanup(&store_offset_pd);

    // if the argp_parse read from a file, cleanup the allocated strings
    script_parse_cleanup();

    return 0;
}
