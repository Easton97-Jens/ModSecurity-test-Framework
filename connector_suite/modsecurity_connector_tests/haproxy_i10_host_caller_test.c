/* Test assertions may carry required side effects; keep assert() active
 * even when a build defines NDEBUG. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include "haproxy_modsecurity_binding.h"
#include "msconnector/block_statuses.h"
#include "msconnector/config.h"
#include "msconnector/late_intervention.h"
#include "msconnector/limits.h"
#include "msconnector/response_hold.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include "msconnector/event_jsonl.h"
#include "msconnector/event_protocol.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* Real ABI declarations above; controlled readonly hooks below. */
#define haproxy_modsecurity_transaction_abort                                  \
  fixture_haproxy_modsecurity_transaction_abort
#define haproxy_modsecurity_transaction_finish_with_decision                   \
  fixture_haproxy_modsecurity_transaction_finish_with_decision
#define haproxy_modsecurity_transaction_set_response_commit_state              \
  fixture_haproxy_modsecurity_transaction_set_response_commit_state
#define haproxy_modsecurity_transaction_finish_request_body                    \
  fixture_haproxy_modsecurity_transaction_finish_request_body
#define haproxy_modsecurity_transaction_finish_response_body                   \
  fixture_haproxy_modsecurity_transaction_finish_response_body
#define haproxy_modsecurity_transaction_request_body_event                     \
  fixture_haproxy_modsecurity_transaction_request_body_event
#define haproxy_modsecurity_transaction_response_body_snapshot                 \
  fixture_haproxy_modsecurity_transaction_response_body_snapshot
#define CF_ISRESP 1U
#define SF_ERR_KILLED 9U
#define SF_ERR_SRVCL 4U
#define SF_ERR_MASK 15U
#define SC_FL_NOLINGER 4U
#define SC_FL_ERROR 8U
#define SC_FL_EOS 16U
#define SC_FL_ABRT_DONE 32U
#define SC_FL_SHUT_DONE 64U
#define HTTP_MSGF_XFER_LEN 2U
#define HTTP_METH_GET 1
#define HTTP_METH_CONNECT 6
#define HTX_FL_PARSING_ERROR 1U
#define HTX_FL_PROCESSING_ERROR 2U
#define HTX_FL_EOM 4U
#define HTX_UNKOWN_PAYLOAD_LENGTH UINT64_MAX
#define FD_LINGER_RISK 128U
#define DB_CHANNEL 1
#define RESPONSE_HEADER_BYTES 40U
struct channel {
  unsigned int flags;
  int buf;
  size_t output;
  unsigned int erase_order;
  unsigned int kept_open;
};
enum htx_blk_type { HTX_BLK_HDR, HTX_BLK_DATA, HTX_BLK_EOT };
struct htx_blk {
  enum htx_blk_type type;
  uint32_t size;
};
/* One header block and at most one data block stand for the whole message. */
struct htx {
  unsigned int flags;
  uint64_t extra;
  uint32_t data;
  struct htx_blk blocks[2];
};
struct ist {
  const char *ptr;
  size_t len;
};
struct http_hdr_ctx {
  struct htx_blk *blk;
  struct ist value;
};
struct http_msg {
  unsigned int flags;
  struct channel *chn;
};
struct http_txn {
  short status;
  int meth;
  struct http_msg rsp;
};
#define REDIRECT_TYPE_LOCATION 2
#define REDIRECT_FLAG_FROM_REQ 4U
struct redirect_rule { int type; int rdr_len; char *rdr_str; int code; unsigned int flags; };
#define CO_FL_XPRT_READY 8U
#define CO_FL_FDLESS 16U
#define SE_FL_T_MUX 1U
struct stream;
struct connection;
struct xprt_ops { void (*shutw)(struct connection *, void *, int); };
struct mux_ops { const char *name; };
struct connection {
  unsigned int flags;
  int fd;
  const struct xprt_ops *xprt;
  void *xprt_ctx;
  const struct mux_ops *mux;
  struct stream *owner;
  unsigned int hard_calls;
  unsigned int clean_calls;
  unsigned int close_notify;
  unsigned int quiet;
  unsigned int hard_order;
  unsigned int clean_order;
  unsigned int stream_shutdowns;
};
struct sedesc { struct connection *conn; unsigned int flags; };
struct stconn { unsigned int flags; unsigned int waits_for_room; unsigned int aborts; unsigned int shutdowns; struct sedesc *sedesc; };
static int sc_ep_test(const struct stconn *sc, unsigned int flags) {
  return (sc->sedesc->flags & flags) != 0;
}
/* HAPROXY_TRANSPORT_API_BEGIN */
/* Public inline bodies of the pinned HAProxy; controlled endpoint structs. */
static inline int conn_xprt_ready(const struct connection *conn)
{
	return (conn->flags & CO_FL_XPRT_READY);
}

static inline const char *conn_get_mux_name(const struct connection *conn)
{
	if (!conn || !conn->mux)
		return "NONE";
	return conn->mux->name;
}

static inline void conn_xprt_shutw(struct connection *c)
{
	/* clean data-layer shutdown */
	if (c->xprt && c->xprt->shutw)
		c->xprt->shutw(c, c->xprt_ctx, 1);
}

static inline void conn_xprt_shutw_hard(struct connection *c)
{
	/* unclean data-layer shutdown */
	if (c->xprt && c->xprt->shutw)
		c->xprt->shutw(c, c->xprt_ctx, 0);
}

static inline struct connection *__sc_conn(const struct stconn *sc)
{
	return sc->sedesc->conn;
}

static inline struct connection *sc_conn(const struct stconn *sc)
{
	if (sc_ep_test(sc, SE_FL_T_MUX))
		return __sc_conn(sc);
	return NULL;
}
/* HAPROXY_TRANSPORT_API_END */
static int conn_fd(const struct connection *conn) { return conn->fd; }
#define FIXTURE_CLIENT_FD 1
static struct { unsigned int state; } fdtab[2];
#define HA_ATOMIC_OR(target, bits) (*(target) |= (bits))
static struct { struct { int maxrewrite; } tune; } global = {{1024}};
struct stream {
  unsigned int flags;
  struct http_txn *txn;
  unsigned int replies;
  unsigned int kills;
  unsigned int stream_aborts;
  struct channel res;
  struct stconn frontend;
  struct stconn *scf;
  struct stconn backend;
  struct stconn *scb;
  struct connection client_conn;
  struct connection server_conn;
  struct sedesc client_desc;
  struct sedesc server_desc;
  unsigned int stream_abort_order;
  unsigned int async_order;
  unsigned int redirects;
  char location[1024];
  size_t delivered_bytes;
};
struct filter {
  void *ctx;
  void *conf;
};
#define FLT_CONF(f) ((f)->conf)
#define ha_warning(...)                                                        \
  do {                                                                         \
    if (0)                                                                     \
      fprintf(stderr, __VA_ARGS__);                                            \
  } while (0)
#define haproxy_modsecurity_transaction_error fixture_haproxy_modsecurity_transaction_error
#define haproxy_modsecurity_error_event_write fixture_haproxy_modsecurity_error_event_write
static msconnector_transaction_error_class fixture_haproxy_modsecurity_transaction_error(
    const haproxy_modsecurity_transaction *t) {
  (void)t;
  return MSCONNECTOR_TRANSACTION_ERROR_CONNECTOR;
}
static int fixture_haproxy_modsecurity_error_event_write(
    const haproxy_modsecurity_decision *d, const char *id, char *line, size_t capacity) {
  assert(d->error_class != MSCONNECTOR_TRANSACTION_ERROR_NONE);
  (void)id;
  return snprintf(line, capacity, "typed technical error\n") > 0;
}
#include "native-haproxy-product-structs.inc"
static int native_result;
static int native_disruptive;
static int native_rule_id;
static const char *native_redirect;
static uint64_t retained_request_bytes;
static uint64_t observed_request_bytes;
static int finish_result;
static int append_result;
static int commit_result;
static int append_calls;
static int finish_calls;
static int abort_calls;
static int commit_calls;
static int response_header_calls;
static unsigned int appended_offset;
static unsigned int appended_length;
static struct htx response_htx;
static const char *response_content_type;
static int response_channel_full;
static struct stream *observed_stream;
static unsigned int socket_shutdown_calls;
/* Socket shutdown is a controlled host boundary here. Client-visible
 * connection closure belongs to the maintained native wire runner. */
int fixture_shutdown(int fd, int how) {
  assert(fd == FIXTURE_CLIENT_FD && how == SHUT_RDWR);
  assert(observed_stream != NULL);
  ++socket_shutdown_calls;
  return 0;
}
#define shutdown fixture_shutdown
static int register_calls;
static int unregistered;
static int redirect_api_result;
static unsigned int redirect_api_calls;
static unsigned int last_redirect_flags;
static struct haproxy_modsecurity_htx_filter_context *observed_context;
static unsigned int call_sequence;
static const struct mux_ops fixture_h1_mux = {"H1"};
static const struct mux_ops fixture_h2_mux = {"H2"};
static const struct mux_ops fixture_quic_mux = {"QUIC"};
static const struct mux_ops fixture_unknown_mux = {"OTHER"};
/* Model the independently traced ssl_sock_shutw contract. This is not wire
 * evidence: only a real host/client retest can establish the TLS result. */
static void fixture_tls_shutw(struct connection *conn, void *context, int clean) {
  assert(context == conn && conn->owner != NULL);
  if (!clean) {
    conn->hard_calls++; conn->quiet = 1; conn->hard_order = ++call_sequence;
    assert(conn->owner->res.output == 0);
  } else {
    conn->clean_calls++; conn->clean_order = ++call_sequence;
    if (!conn->quiet) conn->close_notify++;
  }
}
static const struct xprt_ops fixture_tls = {fixture_tls_shutw};
static const struct xprt_ops fixture_raw = {NULL};
static void initialize_transports(struct stream *s) {
  memset(&s->frontend, 0, sizeof(s->frontend));
  memset(&s->backend, 0, sizeof(s->backend));
  s->client_conn = (struct connection){.flags=CO_FL_XPRT_READY, .fd=FIXTURE_CLIENT_FD,
    .xprt=&fixture_tls, .mux=&fixture_h1_mux, .owner=s};
  s->server_conn = s->client_conn;
  s->client_conn.xprt_ctx = &s->client_conn;
  s->server_conn.xprt_ctx = &s->server_conn;
  s->client_desc = (struct sedesc){&s->client_conn, SE_FL_T_MUX};
  s->server_desc = (struct sedesc){&s->server_conn, SE_FL_T_MUX};
  s->frontend.sedesc=&s->client_desc; s->backend.sedesc=&s->server_desc;
  s->scf=&s->frontend; s->scb=&s->backend;
}
static void http_set_term_flags(const struct stream *s) { (void)s; }
static void *http_error_message(const struct stream *s) {
  (void)s;
  return NULL;
}
static void http_reply_and_close(struct stream *s, short status, void *reply) {
  (void)reply;
  assert(status == s->txn->status);
  s->replies++;
}
/* Controlled public reply boundary; full HTX serialization is a native host obligation. */
static int http_apply_redirect_rule(const struct redirect_rule *rule,struct stream *s,struct http_txn *txn) {
  assert(s && txn==s->txn && rule->type==REDIRECT_TYPE_LOCATION);
  assert(observed_context->lifecycle.disabled && observed_context->transaction==NULL);
  assert(rule->rdr_len>0 && (size_t)rule->rdr_len<sizeof(s->location));
  assert(rule->rdr_str[rule->rdr_len]==0);
  redirect_api_calls++;last_redirect_flags=rule->flags;
  if(redirect_api_result!=1)return redirect_api_result;
  memcpy(s->location,rule->rdr_str,(size_t)rule->rdr_len+1U);
  txn->status=(short)rule->code;s->replies++;s->redirects++;
  return 1;
}
void channel_htx_erase(struct channel *channel, const struct htx *htx) {
  (void)htx;
  channel->output = 0;
  channel->buf = 0;
  channel->erase_order = ++call_sequence;
}
void stream_abort(struct stream *s) { s->stream_aborts++; s->stream_abort_order=++call_sequence; }
void sc_abort(struct stconn *sc) { sc->aborts++; }
void sc_shutdown(struct stconn *sc) {
  sc->shutdowns++;
  if (!sc->sedesc) return;
  struct connection *conn=sc_conn(sc);
  if (!conn || !conn_xprt_ready(conn)) return;
  const char *mux=conn_get_mux_name(conn);
  if (mux && strcmp(mux,"H1")==0) conn_xprt_shutw(conn);
  else if (mux && strcmp(mux,"H2")==0) conn->stream_shutdowns++;
}
static void stream_shutdown(struct stream *s, unsigned int reason) {
  assert(reason == SF_ERR_KILLED);
  s->kills++;
  s->async_order = ++call_sequence;
}
static void unregister_data_filter(const struct stream *s,
                                   const struct channel *c,
                                   const struct filter *f) {
  (void)s;
  (void)c;
  (void)f;
  unregistered++;
}
static void register_data_filter(const struct stream *s,
                                 const struct channel *c,
                                 const struct filter *f) {
  (void)s;
  (void)c;
  (void)f;
  register_calls++;
}
static void haproxy_modsecurity_htx_request_snapshot_free(
    const struct haproxy_modsecurity_htx_filter_context *c) {
  (void)c;
}

static void fixture_haproxy_modsecurity_transaction_abort(
    const haproxy_modsecurity_transaction *t) {
  (void)t;
  abort_calls++;
}
static int fixture_haproxy_modsecurity_transaction_finish_with_decision(
    const haproxy_modsecurity_transaction *t, haproxy_modsecurity_decision *d) {
  if (finish_result != 0) d->error_class = MSCONNECTOR_TRANSACTION_ERROR_CLEANUP_INCOMPLETE;
  (void)t;
  finish_calls++;
  return finish_result;
}
static int fixture_haproxy_modsecurity_transaction_set_response_commit_state(
    const haproxy_modsecurity_transaction *t, int headers, int body) {
  (void)t;
  assert(headers == 1 && body == 0);
  commit_calls++;
  return commit_result;
}
static int fixture_haproxy_modsecurity_transaction_finish_request_body(
    const haproxy_modsecurity_transaction *t, haproxy_modsecurity_decision *d) {
  (void)t;
  memset(d, 0, sizeof(*d));
  finish_calls++;
  return native_result;
}
static int fixture_haproxy_modsecurity_transaction_request_body_event(
    const haproxy_modsecurity_transaction *t, msconnector_event *event,
    msconnector_error *error) {
  (void)t;
  (void)error;
  msconnector_event_init(event);
  event->body.bytes_seen = observed_request_bytes;
  event->body.bytes_inspected = retained_request_bytes;
  return 1;
}
#ifdef HAPROXY_MODSECURITY_PHASE4_RULE_CAPACITY
static int fixture_haproxy_modsecurity_transaction_response_body_snapshot(
    const haproxy_modsecurity_transaction *t,
    haproxy_modsecurity_phase4_snapshot *snapshot, msconnector_error *error) {
  (void)t;
  (void)snapshot;
  msconnector_error_set(error, MSCONNECTOR_ERROR_PHASE_SEQUENCE,
      "controlled host fixture has no completed native P4 snapshot", "fixture");
  return 0;
}
#endif
static int fixture_haproxy_modsecurity_transaction_finish_response_body(
    const haproxy_modsecurity_transaction *t, haproxy_modsecurity_decision *d) {
  (void)t;
  memset(d, 0, sizeof(*d));
  d->phase = 4;
  d->disruptive = native_disruptive;
  d->rule_id = native_rule_id;
  d->status = 200;
  if (native_redirect != NULL) {
    d->status = 302;
    (void)snprintf(d->action, sizeof(d->action), "redirect");
    (void)snprintf(d->redirect_url, sizeof(d->redirect_url), "%s", native_redirect);
  } else if (native_disruptive) {
    d->status = 403;
    (void)snprintf(d->action, sizeof(d->action), "deny");
  }
  finish_calls++;
  return native_result;
}
static int
haproxy_modsecurity_htx_append_request_payload(const struct filter *f,
                                               const struct http_msg *m,
                                               unsigned int o, unsigned int n) {
  (void)f;
  (void)m;
  appended_offset = o;
  appended_length = n;
  append_calls++;
  return append_result;
}
static int haproxy_modsecurity_htx_append_response_payload(
    const struct filter *f, const struct http_msg *m, unsigned int o,
    unsigned int n) {
  return haproxy_modsecurity_htx_append_request_payload(f, m, o, n);
}
static int haproxy_modsecurity_htx_process_response_headers(
    const struct stream *s, struct filter *f, const struct http_msg *m) {
  (void)s;
  (void)m;
  response_header_calls++;
  ((struct haproxy_modsecurity_htx_filter_context *)f->ctx)
      ->response.headers_seen = 1;
  return native_result;
}
/* Controlled HTX and channel state; a real message is a live-host obligation. */
static struct htx *htxbuf(const int *b) {
  (void)b;
  return &response_htx;
}
static struct htx *htx_from_buf(const int *b) { return htxbuf(b); }
static void htx_to_buf(const struct htx *h, const int *b) {
  (void)b;
  assert(h == &response_htx);
}
static const int *b_alloc(const int *b, int priority) {
  assert(priority == DB_CHANNEL);
  return b;
}
static struct htx_blk *htx_add_endof(struct htx *h, enum htx_blk_type type) {
  assert(type == HTX_BLK_EOT);
  return &h->blocks[0];
}
static const struct htx_blk *htx_get_first_blk(const struct htx *h) {
  return &h->blocks[0];
}
static const struct htx_blk *htx_get_next_blk(const struct htx *h,
                                              const struct htx_blk *blk) {
  return blk == &h->blocks[0] ? &h->blocks[1] : NULL;
}
static enum htx_blk_type htx_get_blk_type(const struct htx_blk *blk) {
  return blk->type;
}
static uint32_t htx_get_blksz(const struct htx_blk *blk) { return blk->size; }
static int htx_expect_more(const struct htx *h) {
  return !(h->flags & HTX_FL_EOM);
}
static struct ist ist(const char *text) {
  return (struct ist){text, strlen(text)};
}
static int http_find_header(const struct htx *h, struct ist name,
                            struct http_hdr_ctx *header, int full) {
  (void)h;
  assert(full && name.len == 12 && memcmp(name.ptr, "content-type", 12) == 0);
  if (response_content_type == NULL) return 0;
  header->value = ist(response_content_type);
  return 1;
}
static inline unsigned int http_get_hdrs_size(const struct htx *h) {
  return h->blocks[0].size;
}
static size_t co_data(const struct channel *c) { return c->output; }
static const struct stconn *chn_prod(const struct channel *c) {
  assert(c->flags & CF_ISRESP);
  return observed_stream->scb;
}
static int sc_waiting_room(const struct stconn *sc) {
  return sc->waits_for_room != 0;
}
static int channel_htx_full(const struct channel *c, const struct htx *h,
                            int reserve) {
  (void)c;
  (void)h;
  assert(reserve == global.tune.maxrewrite);
  return response_channel_full;
}
static inline void channel_dont_close(struct channel *c) { c->kept_open++; }
static int haproxy_modsecurity_htx_handle_request_headers(
    const struct stream *s, const struct filter *f, const struct http_msg *m) {
  (void)s;
  (void)f;
  (void)m;
  assert(0 && "terminal request was restarted");
  return 1;
}
/* The spool replay path is covered by the separate native wire runner. This
 * older caller fixture must fail if it accidentally enters that path. */
int haproxy_modsecurity_htx_replay_request(
    struct stream *s, struct filter *filter, const struct http_msg *msg,
    unsigned int len) {
  (void)s; (void)filter; (void)msg; (void)len;
  assert(!"request spool replay is outside this controlled caller fixture");
  return -1;
}
#include "native-haproxy-product-functions.inc"
struct fixture_environment {
  struct haproxy_modsecurity_htx_filter_context c;
  struct haproxy_modsecurity_htx_filter_config config;
  struct filter f;
  struct http_txn txn;
  struct stream s;
  struct stream neighbour;
  struct channel request_channel;
  struct channel response_channel;
  struct http_msg req;
  struct http_msg res;
};
/* A response whose body is complete in the channel buffer. */
static void set_response(uint32_t body, unsigned int flags) {
  response_htx = (struct htx){.flags = flags, .extra = 0,
    .data = RESPONSE_HEADER_BYTES + body,
    .blocks = {{HTX_BLK_HDR, RESPONSE_HEADER_BYTES}, {HTX_BLK_DATA, body}}};
}
static void reset(struct fixture_environment *e) {
  struct haproxy_modsecurity_htx_filter_context *c = &e->c;
  struct stream *s = &e->s;
  memset(c, 0, sizeof(*c));
  c->config = &e->config;
  c->transaction = (haproxy_modsecurity_transaction *)c;
  c->request.headers_seen = 1;
  c->request.finished = 1;
  memset(s, 0, sizeof(*s));
  e->txn = (struct http_txn){.status = 200, .meth = HTTP_METH_GET,
    .rsp = {.flags = HTTP_MSGF_XFER_LEN}};
  s->txn = &e->txn;
  initialize_transports(s);
  e->response_channel = (struct channel){.flags = CF_ISRESP};
  e->res = (struct http_msg){HTTP_MSGF_XFER_LEN, &e->response_channel};
  fdtab[FIXTURE_CLIENT_FD].state = 0;
  set_response(16U, HTX_FL_EOM);
  response_content_type = "text/plain";
  response_channel_full = 0;
  observed_context = c;
  observed_stream = s;
  redirect_api_result = 1;
  redirect_api_calls = 0;
  last_redirect_flags = 0;
  call_sequence = 0;
  native_result = 0;
  native_disruptive = 0;
  native_rule_id = 0;
  socket_shutdown_calls = 0;
  native_redirect = NULL;
  retained_request_bytes = 0;
  observed_request_bytes = 0;
  append_result = 0;
  finish_result = 0;
  commit_result = 0;
  append_calls = 0;
  finish_calls = 0;
  abort_calls = 0;
  commit_calls = 0;
  response_header_calls = 0;
  appended_offset = 0;
  appended_length = 0;
  register_calls = 0;
  unregistered = 0;
}
/* P3 is done and the response headers have already left the filter. */
static void reset_committed(struct fixture_environment *e) {
  reset(e);
  e->c.response.headers_seen = 1;
  e->c.response.headers_committed = 1;
}
static void initialize_environment(struct fixture_environment *e) {
  memset(e, 0, sizeof(*e));
  e->f = (struct filter){&e->c, &e->config};
  e->neighbour.txn = &e->txn;
  initialize_transports(&e->neighbour);
  e->req.chn = &e->request_channel;
}
static void check_neighbour_untouched(const struct fixture_environment *e) {
  assert(e->neighbour.kills == 0 && e->neighbour.replies == 0);
  assert(e->neighbour.client_conn.hard_calls == 0);
  assert(e->neighbour.client_conn.clean_calls == 0);
}
static void check_terminal(struct fixture_environment *e, int commitment) {
  reset(e);
  e->c.response.headers_seen = 1;
  e->c.response.headers_committed = commitment != 0;
  e->c.response.body_started = commitment == 2;
  haproxy_modsecurity_htx_fail_closed_request_phase(&e->s, &e->c,
                                                    "technical failure");
  assert(e->c.lifecycle.fail_closed && e->c.lifecycle.disabled);
  assert(e->s.replies == (unsigned int)(commitment == 0));
  assert(e->s.kills == (unsigned int)(commitment != 0));
  assert(commitment == 0 ? e->txn.status == 500 : e->txn.status == 200);
  haproxy_modsecurity_htx_fail_closed_request_phase(&e->s, &e->c,
                                                    "second failure");
  assert(e->s.replies + e->s.kills == 1 && abort_calls == 1);
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->req) ==
         -1);
  assert(haproxy_modsecurity_htx_filter_request_payload(&e->s, &e->f, &e->req,
                                                        0, 4) == -1);
  assert(haproxy_modsecurity_htx_filter_http_payload(&e->s, &e->f, &e->res, 0,
                                                     4) == -1);
  assert(haproxy_modsecurity_htx_filter_http_end(&e->s, &e->f, &e->res) == -1);
  assert(append_calls == 0 && finish_calls == 0);
  check_neighbour_untouched(e);
}
static void check_failures(struct fixture_environment *e) {
  /* Response headers after the commitment. */
  reset_committed(e);
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
         -1);
  assert(e->s.kills == 1 && e->s.replies == 0 && e->txn.status == 200);
  /* Binding failures reach the actual payload/EOS host caller. */
  reset(e);
  e->c.request.finished = 0;
  append_result = 1;
  assert(haproxy_modsecurity_htx_filter_http_payload(&e->s, &e->f, &e->req, 0,
                                                     4) == -1);
  assert(e->s.replies == 1 && append_calls == 1 && abort_calls == 1);
  reset_committed(e);
  append_result = 1;
  assert(haproxy_modsecurity_htx_filter_http_payload(&e->s, &e->f, &e->res, 0,
                                                     4) == -1);
  assert(e->s.kills == 1 && e->s.replies == 0 && append_calls == 1);
  reset_committed(e);
  native_result = 1;
  assert(haproxy_modsecurity_htx_filter_http_end(&e->s, &e->f, &e->res) == -1);
  assert(e->s.kills == 1 && e->s.replies == 0 && finish_calls == 1);
  /* Failed terminal Common completion may never turn into success. */
  reset_committed(e);
  finish_result = 1;
  assert(haproxy_modsecurity_htx_filter_http_end(&e->s, &e->f, &e->res) == -1);
  assert(e->s.kills == 1 && e->s.replies == 0 && finish_calls == 2);
  /* A failed response-header phase is still before the commitment. */
  reset(e);
  native_result = 1;
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
         1);
  assert(e->s.replies == 1 && e->s.kills == 0 && e->txn.status == 500);
  assert(!e->c.response.headers_committed && register_calls == 0);
  /* The same applies to a failed acknowledgement of the commitment. */
  reset(e);
  set_response(MSCONNECTOR_RESPONSE_HOLD_LIMIT + 1U, 0U);
  commit_result = 1;
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
         -1);
  assert(e->s.replies == 1 && e->s.kills == 0 &&
         !e->c.response.headers_committed && register_calls == 0);
}
/* Host input must be complete; native ProcessPartial remains an Engine Allow
 * with fewer inspected bytes, without changing the exact body held for replay. */
static void check_complete_request(struct fixture_environment *e) {
  for (int scenario = 0; scenario < 3; ++scenario) {
    reset(e);
    e->config.require_complete_request = 1;
    e->c.request.finished = 0;
    e->c.request.payload_bytes_seen = 9;
    observed_request_bytes = scenario == 0 ? 8U : 9U;
    retained_request_bytes = scenario == 2 ? 9U : 8U;
    assert(haproxy_modsecurity_htx_filter_http_end(&e->s, &e->f, &e->req) == 1);
    assert(e->c.lifecycle.fail_closed == (scenario == 0));
    assert(e->s.replies == (unsigned int)(scenario == 0) && e->s.kills == 0);
    e->config.require_complete_request = 0;
  }
}
static void check_precommit_redirect_phase(struct fixture_environment *e, int phase) {
  reset(e);
  e->c.response.headers_seen=phase>=3;
  haproxy_modsecurity_decision d={0};
  d.phase=phase;d.disruptive=1;d.status=302;d.rule_id=1100202;
  strcpy(d.action,"redirect");
  strcpy(d.redirect_url,"https://no-crs.invalid/phase3-redirect");
  assert(haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed(&e->s,&e->c,&d,"redirect"));
  assert(e->s.txn->status==302 && e->s.replies==1 && e->s.kills==0);
  assert(e->s.redirects==1 && strcmp(e->s.location,d.redirect_url)==0);
  assert(last_redirect_flags==(phase<=2?REDIRECT_FLAG_FROM_REQ:0U));
  assert(finish_calls==1 && e->c.transaction==NULL && !e->c.lifecycle.fail_closed);
  haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed(&e->s,&e->c,&d,"reentry");
  assert(e->s.redirects==1 && e->s.replies==1 && finish_calls==1);
}
static void check_literal_precommit_redirect(struct fixture_environment *e, int code) {
  reset(e);
  haproxy_modsecurity_decision d={0};d.phase=3;d.disruptive=1;d.status=code;
  strcpy(d.action,"redirect");strcpy(d.redirect_url,"/literal/%[path]?value=%0d%0a");
  assert(haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed(&e->s,&e->c,&d,"literal redirect"));
  assert(e->s.txn->status==code && strcmp(e->s.location,d.redirect_url)==0);
}
static void check_precommit_redirect(struct fixture_environment *e) {
  for (int phase = 1; phase <= 4; ++phase) {
    check_precommit_redirect_phase(e, phase);
  }
  const int codes[] = {301, 302, 303, 307, 308};
  for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); ++i) {
    check_literal_precommit_redirect(e, codes[i]);
  }
}
static void configure_redirect_failure(struct fixture_environment *e,
                                       haproxy_modsecurity_decision *d, int failure) {
  switch(failure) {
    case 0:d->status=304;break;
    case 1:d->redirect_url[0]=0;break;
    case 2:strcpy(d->redirect_url,"/bad\r\nInjected: yes");break;
    case 3:strcpy(d->redirect_url,"/bad\tvalue");break;
    case 4:d->redirect_url[0]=127;d->redirect_url[1]=0;break;
    case 5:memset(d->redirect_url,'x',sizeof(d->redirect_url));break;
    case 6:redirect_api_result=0;break;
    case 7:redirect_api_result=2;break;
    case 8:finish_result=1;break;
    case 9:
      e->c.lifecycle.fail_closed=1;
      e->c.lifecycle.error.error_class=MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT;
      e->c.lifecycle.error.phase=2;e->c.lifecycle.error.status=504;break;
    case 10:e->c.response.headers_committed=1;break;
    case 11:e->c.lifecycle.fail_closed=1;break;
    default: assert(0 && "unknown redirect failure variant"); break;
  }
}
static void check_redirect_failure(struct fixture_environment *e, int failure) {
  reset(e);
  e->c.response.headers_seen=1;
  haproxy_modsecurity_decision d={0};d.phase=3;d.disruptive=1;d.status=302;
  strcpy(d.action,"redirect");strcpy(d.redirect_url,"https://no-crs.invalid/phase3-redirect");
  configure_redirect_failure(e, &d, failure);
  assert(!haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed(&e->s,&e->c,&d,"invalid redirect"));
  assert(e->s.redirects==0 && e->s.location[0]==0);
  if(failure==10)assert(e->s.replies==0 && e->s.kills==1 && e->s.txn->status==200);
  else assert(e->s.replies==1 && e->s.txn->status==500 && e->s.kills==0);
  assert(redirect_api_calls==(unsigned int)(failure==6 || failure==7));
  if(failure==9) {
    assert(e->c.lifecycle.error.error_class==MSCONNECTOR_TRANSACTION_ERROR_ENGINE_TIMEOUT);
    assert(e->c.lifecycle.error.phase==2 && e->c.lifecycle.error.status==504);
  } else if(failure!=8)assert(e->c.lifecycle.error.phase==3);
  unsigned int replies=e->s.replies;
  unsigned int kills=e->s.kills;
  assert(!haproxy_modsecurity_htx_apply_precommit_decision_or_fail_closed(&e->s,&e->c,&d,"reentry"));
  assert(e->s.replies==replies && e->s.kills==kills);
}
/* The filter waits at the header boundary while more of a small body can
 * still arrive, and it runs P3 only once. */
static void check_hold_waits(struct fixture_environment *e) {
  reset(e);
  set_response(16U, 0U);
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
         0);
  assert(e->c.response.holding && !e->c.response.headers_committed);
  assert(e->response_channel.kept_open == 1);
  assert(append_calls == 0 && finish_calls == 0 && commit_calls == 0);
  set_response(32U, HTX_FL_EOM);
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
         1);
  assert(response_header_calls == 1 && append_calls == 1);
  assert(appended_offset == RESPONSE_HEADER_BYTES && appended_length == 32U);
  assert(e->c.response.headers_committed && !e->c.response.holding);
  assert(commit_calls == 1 && finish_calls == 2 && register_calls == 0);
  assert(e->s.replies == 0 && e->s.kills == 0);
}
/* Uncorrelated disruptive metadata (rule_id=0), redirects and technical
 * failures retain native status handling; healthy rules are checked below. */
static void check_hold_decides(struct fixture_environment *e) {
  reset(e);
  native_disruptive = 1;
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
         1);
  assert(e->s.replies == 1 && e->s.kills == 0 && e->txn.status == 403);
  assert(!e->c.response.headers_committed && commit_calls == 0);
  reset(e);
  native_disruptive = 1;
  native_redirect = "https://no-crs.invalid/phase4-redirect";
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
         1);
  assert(e->s.redirects == 1 && e->s.kills == 0 && e->txn.status == 302);
  /* Technical failures of a held response select the error status. */
  for (int failure = 0; failure < 4; ++failure) {
    reset(e);
    append_result = failure == 0;
    commit_result = failure == 1;
    finish_result = failure == 2;
    if (failure == 3) e->response_channel.output = response_htx.data;
    assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
           1);
    assert(e->s.replies == 1 && e->s.kills == 0 && e->txn.status == 500);
    assert(e->c.lifecycle.fail_closed && !e->c.response.headers_committed);
  }
}
#if FIXTURE_HELD_RULE_POLICY
static void check_held_rule_policy(struct fixture_environment *e,
    enum msconnector_phase4_mode mode) {
  reset(e);
  native_disruptive = 1;
  native_rule_id = 1250952;
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) == 1);
  assert(finish_calls == 2);
  if (mode == MSCONNECTOR_PHASE4_MODE_SAFE) {
    assert(e->txn.status == 200 && e->s.replies == 0 && e->s.kills == 0);
    assert(e->c.response.headers_committed && socket_shutdown_calls == 0);
  } else if (mode == MSCONNECTOR_PHASE4_MODE_STRICT) {
    assert(e->txn.status == 200 && e->s.replies == 0 && e->s.kills == 1);
    assert(!e->c.response.headers_committed && e->c.response.connection_aborted);
    assert(socket_shutdown_calls == 1);
  } else {
    assert(e->txn.status == 403 && e->s.replies == 1 && e->s.kills == 0);
    assert(!e->c.response.headers_committed && socket_shutdown_calls == 0);
  }
}
#endif
static void configure_release(struct fixture_environment *e, int reason) {
  set_response(16U, 0U);
  switch (reason) {
    case 0: set_response(MSCONNECTOR_RESPONSE_HOLD_LIMIT + 1U, 0U); break;
    case 1: response_htx.extra = MSCONNECTOR_RESPONSE_HOLD_LIMIT; break;
    case 2: response_content_type = "text/event-stream; charset=utf-8"; break;
    case 3: e->txn.meth = HTTP_METH_CONNECT; break;
    case 4: e->txn.status = 101; break;
    case 5: response_channel_full = 1; break;
    case 6: e->s.backend.waits_for_room = 1; break;
    case 7: e->s.frontend.flags = SC_FL_ERROR; break;
    case 8: e->s.frontend.flags = SC_FL_SHUT_DONE; break;
    default: assert(0 && "unknown release variant"); break;
  }
}
static void check_hold_releases(struct fixture_environment *e) {
  for (int reason = 0; reason < 9; ++reason) {
    reset(e);
    configure_release(e, reason);
    assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
           1);
    assert(e->c.response.headers_committed && register_calls == 1);
    assert(append_calls == 0 && finish_calls == 0 && commit_calls == 1);
    assert(e->s.replies == 0 && e->s.kills == 0);
  }
  /* A complete body of exactly the limit is still held. */
  reset(e);
  set_response(MSCONNECTOR_RESPONSE_HOLD_LIMIT, HTX_FL_EOM);
  native_disruptive = 1;
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
         1);
  assert(e->txn.status == 403 && e->s.replies == 1);
}
static void configure_backend_end(struct fixture_environment *e, int reason) {
  set_response(16U, 0U);
  switch (reason) {
    case 0: e->s.backend.flags = SC_FL_EOS; break;
    case 1: e->s.backend.flags = SC_FL_ERROR; break;
    case 2: e->s.backend.flags = SC_FL_ABRT_DONE; break;
    case 3: response_htx.flags = HTX_FL_PARSING_ERROR; break;
    case 4: response_htx.flags = HTX_FL_PROCESSING_ERROR; break;
    case 5: e->res.flags = 0; e->s.backend.flags = SC_FL_EOS | SC_FL_ERROR; break;
    default: assert(0 && "unknown backend end variant"); break;
  }
}
static void check_hold_backend_end(struct fixture_environment *e) {
  for (int reason = 0; reason < 6; ++reason) {
    reset(e);
    configure_backend_end(e, reason);
    assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
           1);
    assert(e->s.replies == 1 && e->s.kills == 0 && e->txn.status == 502);
    assert(e->c.lifecycle.error.error_class ==
           MSCONNECTOR_TRANSACTION_ERROR_UPSTREAM_DISCONNECT);
    assert((e->s.flags & SF_ERR_MASK) == SF_ERR_SRVCL);
    assert(finish_calls == 0 && !e->c.response.headers_committed);
  }
  /* Without an announced length a clean close ends the response. */
  reset(e);
  set_response(16U, 0U);
  e->res.flags = 0;
  e->s.backend.flags = SC_FL_EOS;
  assert(haproxy_modsecurity_htx_filter_http_headers(&e->s, &e->f, &e->res) ==
         1);
  assert(e->c.response.headers_committed && e->s.replies == 0 &&
         finish_calls == 2);
}
/* Only Safe forwards a committed response in spite of a P4 decision. */
static void check_late_decision_case(struct fixture_environment *e, size_t queued,
                                     int delivered,
                                     enum msconnector_phase4_mode mode) {
  reset_committed(e);
  e->config.common_config.phase4_mode = mode;
  e->s.res.output = queued;
  e->s.delivered_bytes = delivered ? 177 : 0;
  native_disruptive = 1;
  int result = haproxy_modsecurity_htx_filter_http_end(&e->s, &e->f, &e->res);
  assert(e->s.delivered_bytes == (delivered ? 177U : 0U));
  if (mode != MSCONNECTOR_PHASE4_MODE_SAFE) {
    /* Positive http_end lets HAProxy advance/forward queued output. */
    assert(result == -1);
    assert(e->s.res.output == 0 && e->s.stream_aborts == 1);
    assert(e->s.frontend.aborts == 1 && e->s.frontend.shutdowns == 1);
    assert(e->s.frontend.flags & SC_FL_NOLINGER);
    assert(e->s.client_conn.hard_calls==1 && e->s.client_conn.clean_calls==1);
    assert(e->s.client_conn.close_notify==0);
    assert(e->s.res.erase_order < e->s.client_conn.hard_order);
    assert(e->s.client_conn.hard_order < e->s.stream_abort_order);
    assert(e->s.client_conn.hard_order < e->s.client_conn.clean_order);
    assert(e->s.client_conn.clean_order < e->s.async_order);
    assert(haproxy_modsecurity_htx_filter_http_end(&e->s, &e->f, &e->res) == -1);
    assert(abort_calls == 1 && finish_calls == 1 && e->s.kills == 1);
  } else {
    assert(result == 1 && e->s.res.output == queued);
    assert(e->s.stream_aborts == 0 && e->s.kills == 0);
    assert(e->s.frontend.aborts == 0 && e->s.frontend.shutdowns == 0);
    assert(e->s.client_conn.hard_calls==0 && e->s.client_conn.clean_calls==0);
  }
  assert(e->s.replies == 0);
  check_neighbour_untouched(e);
  assert(e->s.server_conn.hard_calls==0 && e->s.server_conn.clean_calls==0);
}
static void check_late_decision(struct fixture_environment *e,
                                enum msconnector_phase4_mode mode) {
  const size_t queued[] = {0, 33, 65537};
  for (size_t n = 0; n < sizeof(queued) / sizeof(queued[0]); ++n) {
    for (int delivered = 0; delivered < 2; ++delivered) {
      check_late_decision_case(e, queued[n], delivered, mode);
    }
  }
  /* An allowed response keeps its queue and its transport. */
  reset_committed(e);
  e->s.res.output = 33;
  assert(haproxy_modsecurity_htx_filter_http_end(&e->s, &e->f, &e->res) == 1);
  assert(e->s.res.output == 33 && e->s.kills == 0);
  assert(e->s.client_conn.hard_calls == 0 && e->s.client_conn.clean_calls == 0);
}
static void check_abort_transport_endpoints(struct fixture_environment *e) {
  haproxy_modsecurity_htx_abort_response_stream(NULL);
  for (int endpoint=0; endpoint<11; ++endpoint) {
    reset(e);
    e->s.res.output=33;
    struct mux_ops nameless={NULL};
    switch(endpoint) {
      case 0: e->s.scf=NULL; break;
      case 1: e->s.frontend.sedesc=NULL; break;
      case 2: e->s.client_desc.flags=0; break;
      case 3: e->s.client_desc.conn=NULL; break;
      case 4: e->s.client_conn.flags=0; e->s.client_conn.xprt_ctx=NULL; break;
      case 5: e->s.client_conn.xprt=&fixture_raw; e->s.client_conn.xprt_ctx=NULL; break;
      case 6: e->s.client_conn.xprt=NULL; break;
      case 7: e->s.client_conn.mux=&fixture_unknown_mux; break;
      case 8:
        e->s.client_conn.mux=&fixture_h2_mux;
        e->neighbour.client_desc.conn=&e->s.client_conn;
        break;
      case 9: e->s.client_conn.mux=NULL; break;
      case 10: e->s.client_conn.mux=&nameless; break;
      default: assert(0 && "unknown transport endpoint variant"); break;
    }
    haproxy_modsecurity_htx_abort_response_stream(&e->s);
    assert(e->s.res.output==0 && e->s.kills==1);
    assert(e->s.client_conn.hard_calls==0);
    assert(e->s.server_conn.hard_calls==0 && e->s.server_conn.clean_calls==0);
    if(endpoint==8) {
      /* Existing H2 stream-shutdown path stays intact; no shared TLS close. */
      assert(e->s.client_conn.stream_shutdowns==1);
      assert(e->s.client_conn.clean_calls==0 && e->s.client_conn.quiet==0);
      assert(e->neighbour.frontend.sedesc->conn==&e->s.client_conn);
      assert(e->neighbour.frontend.sedesc->conn->hard_calls==0);
      e->neighbour.client_desc.conn=&e->neighbour.client_conn;
    }
    assert(e->neighbour.frontend.aborts==0 && e->neighbour.frontend.shutdowns==0);
    check_neighbour_untouched(e);
  }
  /* A client that knows the length notices the short body. Otherwise only a
   * TCP reset tells an aborted response from a complete one. */
  for (int announced = 0; announced < 2; ++announced) {
    reset(e);
    e->txn.rsp.flags = announced ? HTTP_MSGF_XFER_LEN : 0U;
    haproxy_modsecurity_htx_abort_response_stream(&e->s);
    assert(e->s.client_conn.hard_calls == 1);
    assert(fdtab[FIXTURE_CLIENT_FD].state == (announced ? 0U : FD_LINGER_RISK));
  }
}
/* The QUIC mux needs an explicit end if the backend announced no length. */
static void check_quic_response_end(struct fixture_environment *e) {
  for (int variant = 0; variant < 7; ++variant) {
    reset_committed(e);
    set_response(16U, 0U);
    e->res.flags = 0;
    e->s.client_conn.mux = &fixture_quic_mux;
    switch (variant) {
      case 0: break;
      case 1: e->res.flags = HTTP_MSGF_XFER_LEN; break;
      case 2: e->s.client_conn.mux = &fixture_h1_mux; break;
      case 3: e->txn.meth = HTTP_METH_CONNECT; break;
      case 4: e->txn.status = 101; break;
      case 5: e->s.backend.flags = SC_FL_ERROR; break;
      case 6: e->s.scf = NULL; break;
      default: assert(0 && "unknown QUIC variant"); break;
    }
    assert(haproxy_modsecurity_htx_filter_http_end(&e->s, &e->f, &e->res) == 1);
    assert(((response_htx.flags & HTX_FL_EOM) != 0U) == (variant == 0));
  }
}
static void check_request_version(void) {
  char version[4];
  const char *valid[] = {"HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0"};
  const char *invalid[] = {"", "HTTP/2", "HTTP/3", "HTTP/1.9", "http/1.1", "HTTP/1.1x"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i) {
    assert(haproxy_modsecurity_htx_request_version((struct ist){valid[i], strlen(valid[i])}, version) == 0);
    assert(strcmp(version, valid[i] + 5) == 0);
  }
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
    assert(haproxy_modsecurity_htx_request_version((struct ist){invalid[i], strlen(invalid[i])}, version) == -1);
    assert(version[0] == 0);
  }
  assert(haproxy_modsecurity_htx_request_version((struct ist){NULL, 8}, version) == -1);
}

int main(void) {
  struct fixture_environment e;
  const enum msconnector_phase4_mode modes[] = {MSCONNECTOR_PHASE4_MODE_OFF,
                                                MSCONNECTOR_PHASE4_MODE_SAFE,
                                                MSCONNECTOR_PHASE4_MODE_STRICT};
  check_request_version();
  initialize_environment(&e);
  for (size_t mode = 0; mode < sizeof(modes) / sizeof(modes[0]); mode++) {
    e.config.common_config.phase4_mode = modes[mode];
    for (int commitment = 0; commitment < 3; commitment++)
      check_terminal(&e, commitment);
    check_failures(&e);
    check_complete_request(&e);
    check_precommit_redirect(&e);
    for (int failure = 0; failure < 12; ++failure)
      check_redirect_failure(&e, failure);
    check_hold_waits(&e);
    check_hold_decides(&e);
#if FIXTURE_HELD_RULE_POLICY
    check_held_rule_policy(&e, modes[mode]);
#endif
    check_hold_releases(&e);
    check_hold_backend_end(&e);
    check_late_decision(&e, modes[mode]);
    check_quic_response_end(&e);
  }
  check_abort_transport_endpoints(&e);
  puts("HAProxy HTX: Off/Safe/Strict x terminal reentry, held and committed "
       "P4 decisions, redirects, native and commit failures, transport abort");
  return 0;
}
