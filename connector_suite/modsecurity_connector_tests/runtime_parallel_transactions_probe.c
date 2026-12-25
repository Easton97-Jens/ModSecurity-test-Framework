/* Compile the actual runtime into this translation unit to place a bounded
 * rendezvous at the native connection callback and inspect registry leases. */
#include RUNTIME_SOURCE
#include "connectors/profile_registry.h"
#include "transaction_phase_test_support.h"
#include "parent_features.h"
#include <pthread.h>

#define WORKERS 4U
#define PER_WORKER 24U

static msconnector_runtime *shared;
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int entered;
static int released;
static int fast_done;
static int slow_ok;
static int fast_ok;
static int (*original_connection)(void *, void *, const msconnector_request *,
    msconnector_decision *, msconnector_error *);

static void checked(int result) {
    if (result != 0) { fprintf(stderr, "pthread operation: %d\n", result); abort(); }
}

static struct timespec deadline(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_REALTIME, &value) != 0) abort();
    value.tv_sec += 3;
    return value;
}

static int connection(void *userdata, void *native, const msconnector_request *request,
    msconnector_decision *decision, msconnector_error *error) {
    if (strcmp(request->uri, "/slow") == 0) {
        checked(pthread_mutex_lock(&gate));
        entered = 1;
        checked(pthread_cond_broadcast(&changed));
        while (!released) checked(pthread_cond_wait(&changed, &gate));
        checked(pthread_mutex_unlock(&gate));
    }
    return original_connection(userdata, native, request, decision, error);
}

static int begin(const char *uri, msconnector_runtime_transaction **tx,
    msconnector_decision *decision, msconnector_error *error) {
    msconnector_request request = {.method="GET", .uri=uri, .http_version="HTTP/1.1",
        .hostname="localhost", .client={"127.0.0.1",12345}, .server={"127.0.0.1",8080}};
    return msconnector_runtime_transaction_begin_request_stream(
        shared, &request, NULL, tx, decision, error);
}

static int lifecycle(const char *uri, int blocked, char *id) {
    msconnector_runtime_transaction *tx = NULL;
    msconnector_decision decision;
    msconnector_error error;
    int ok = begin(uri, &tx, &decision, &error);
    if (ok && id != NULL) {
        snprintf(id, MSCONNECTOR_MAX_TRANSACTION_ID_LENGTH, "%s",
            msconnector_runtime_transaction_id(tx));
    }
    if (ok) ok = blocked ? decision.disruptive && decision.http_status == 403 : !decision.disruptive;
    if (ok && !blocked) {
        msconnector_response response = {.status=200,.http_version="HTTP/1.1"};
        ok = msconnector_runtime_transaction_finish_request_body(tx, &decision, &error) &&
            !decision.disruptive;
        if (ok) {
            ok = msconnector_runtime_transaction_process_response_headers(tx, &response, &decision, &error) &&
                !decision.disruptive;
        }
        if (ok) {
            ok = msconnector_runtime_transaction_finish_response_body(tx, &decision, &error) &&
                !decision.disruptive;
        }
    }
    if (ok) ok = msconnector_runtime_transaction_finish(tx, &error);
    if (!ok) fprintf(stderr, "lifecycle %s: %s\n", uri, error.message);
    msconnector_runtime_transaction_destroy(&tx);
    return ok;
}

static void *slow(void *unused) {
    (void)unused; slow_ok = lifecycle("/slow", 0, NULL); return NULL;
}
static void *fast(void *unused) {
    (void)unused; fast_ok = lifecycle("/fast", 0, NULL);
    checked(pthread_mutex_lock(&gate));
    fast_done = 1;
    checked(pthread_cond_broadcast(&changed));
    checked(pthread_mutex_unlock(&gate));
    return NULL;
}

static int overlap(void) {
    pthread_t a;
    pthread_t b;
    struct timespec until = deadline();
    checked(pthread_create(&a, NULL, slow, NULL));
    checked(pthread_mutex_lock(&gate));
    while (!entered) {
        int result = pthread_cond_timedwait(&changed, &gate, &until);
        if (result == ETIMEDOUT) break;
        checked(result);
    }
    int saw_entered = entered;
    checked(pthread_mutex_unlock(&gate));
    checked(pthread_create(&b, NULL, fast, NULL));
    until = deadline();
    checked(pthread_mutex_lock(&gate));
    while (!fast_done) {
        int result = pthread_cond_timedwait(&changed, &gate, &until);
        if (result == ETIMEDOUT) break;
        checked(result);
    }
    int independent = saw_entered && fast_done;
    released = 1;
    checked(pthread_cond_broadcast(&changed));
    checked(pthread_mutex_unlock(&gate));
    checked(pthread_join(a, NULL));
    checked(pthread_join(b, NULL));
    return independent && slow_ok && fast_ok;
}

typedef struct worker_result {
    char ids[PER_WORKER][MSCONNECTOR_MAX_TRANSACTION_ID_LENGTH];
    unsigned errors;
} worker_result;

static void *many(void *argument) {
    worker_result *result = argument;
    for (unsigned i = 0; i < PER_WORKER; ++i) {
        if (!lifecycle("/blocked", 1, result->ids[i])) ++result->errors;
    }
    return NULL;
}

static int id_is_unique(const worker_result *results, unsigned worker, unsigned index) {
    for (unsigned k = 0; k <= worker; ++k) {
        unsigned stop = k == worker ? index : PER_WORKER;
        for (unsigned l = 0; l < stop; ++l) {
            if (strcmp(results[worker].ids[index], results[k].ids[l]) == 0) return 0;
        }
    }
    return 1;
}

static int concurrent_ids(void) {
    pthread_t threads[WORKERS];
    worker_result results[WORKERS] = {0};
    for (unsigned i = 0; i < WORKERS; ++i) checked(pthread_create(&threads[i], NULL, many, &results[i]));
    for (unsigned i = 0; i < WORKERS; ++i) checked(pthread_join(threads[i], NULL));
    for (unsigned i = 0; i < WORKERS; ++i) {
        if (results[i].errors != 0) return 0;
        for (unsigned j = 0; j < PER_WORKER; ++j) {
            if (results[i].ids[j][0] == '\0') return 0;
            if (!id_is_unique(results, i, j)) return 0;
        }
    }
    return 1;
}

#if PARENT_HAS_COMPANION
static int claim_lease(void) {
    msconnector_runtime_response_companion_registry registry;
    msconnector_runtime_response_companion_session duplicate;
    msconnector_runtime_transaction *tx = NULL;
    msconnector_decision decision;
    msconnector_error error;
    char handle[MSCONNECTOR_RUNTIME_RESPONSE_COMPANION_HANDLE_SIZE];
    if (!begin("/lease", &tx, &decision, &error) || decision.disruptive ||
        !msconnector_runtime_transaction_finish_request_body(tx, &decision, &error)) {
        msconnector_runtime_transaction_destroy(&tx); return 0;
    }
    memset(handle, 'a', sizeof(handle) - 1U); handle[sizeof(handle) - 1U] = '\0';
    msconnector_runtime_response_companion_registry_init(&registry);
    msconnector_runtime_response_companion_entry *entry = &registry.entries[0];
    entry->occupied = 1; entry->in_use = 1; entry->transport_claimed = 1;
    entry->transaction = tx; entry->expires_at_ms = 1; entry->ttl_ms = 1000;
    memcpy(entry->response_handle, handle, sizeof(handle));
    int rejected = !msconnector_runtime_response_companion_claim_handle(
        &registry, handle, &duplicate, &error);
    int retained = entry->occupied && entry->in_use && entry->transport_claimed &&
        entry->transaction == tx && !duplicate.active;
    if (!retained) {
        /* A broken runtime already destroyed the native transaction. */
        return 0;
    }
    msconnector_response response = {.status=200,.http_version="HTTP/1.1"};
    int usable = msconnector_runtime_transaction_process_response_headers(tx, &response, &decision, &error) &&
        msconnector_runtime_transaction_finish_response_body(tx, &decision, &error) &&
        msconnector_runtime_transaction_finish(tx, &error);
    /* Ordinary expiry must still reclaim the same real transaction after its
     * owner releases the lease. No retained pointer is dereferenced afterwards. */
    entry->in_use = 0; entry->transport_claimed = 0;
    int expired = msconnector_runtime_response_companion_expire(&registry, transaction_now_ms()) == 1U &&
        !entry->occupied && entry->transaction == NULL;
    return rejected && retained && usable && expired;
}
#else
/* Only the response companion hands out leases. */
static int claim_lease(void) { return 1; }
#endif

int main(int argc, char **argv) {
    char error[512];
    if (argc != 2) return 2;
    if (!msconnector_runtime_create("apache", argv[1], &shared, error, sizeof(error))) {
        msconnector_test_print_diagnostic("runtime create", error); return 2;
    }
    if (!msconnector_runtime_set_event_integration_mode(shared, "native-httpd-module") ||
        !msconnector_runtime_set_transaction_profile(shared, msconnector_profile_registry_find("apache"))) return 2;
    original_connection = shared->engine.ops.process_connection;
    shared->engine.ops.process_connection = connection;
    int independent = overlap();
    int controls = lifecycle("/allowed", 0, NULL) && lifecycle("/blocked", 1, NULL);
    int ids = concurrent_ids();
    int lease = claim_lease();
    msconnector_runtime_destroy(&shared);
    printf("{\"independent_overlap\":%d,\"allow_block_lifecycle\":%d,"
        "\"unique_ids\":%d,\"expired_duplicate_lease\":%d,\"concurrent_transactions\":%u}\n",
        independent, controls, ids, lease, WORKERS * PER_WORKER);
    return !(independent && controls && ids && lease);
}
