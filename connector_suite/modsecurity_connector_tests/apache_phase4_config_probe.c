/* Exercise real Common configuration semantics with Apache's runtime resolver.
 * No Apache runtime or APR operation is simulated by this bounded probe. */
#include <stdio.h>
#include <string.h>

/* msc_config.h declares pool-taking APIs; this probe invokes none of them. */
typedef struct apr_pool_t apr_pool_t;
#include "msc_config.h"

static int unchanged(const msconnector_config *config,
    const unsigned char *before)
{
    return memcmp(config, before, sizeof(*config)) == 0;
}

static int check_unmerged_default(void)
{
    msconnector_config config = {0};
    msconnector_config_init(&config);
    unsigned char before[sizeof(config)];
    memcpy(before, &config, sizeof(config));
    return config.phase4_mode == MSCONNECTOR_PHASE4_MODE_UNSET
        && msc_config_effective_phase4_mode(&config) == MSCONNECTOR_PHASE4_MODE_OFF
        && unchanged(&config, before);
}

static int check_explicit_modes(void)
{
    const enum msconnector_phase4_mode modes[] = {
        MSCONNECTOR_PHASE4_MODE_OFF, MSCONNECTOR_PHASE4_MODE_SAFE,
        MSCONNECTOR_PHASE4_MODE_STRICT
    };
    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
        msconnector_config config = {0};
        msconnector_config_init(&config);
        config.phase4_mode = modes[i];
        unsigned char before[sizeof(config)];
        memcpy(before, &config, sizeof(config));
        if (msc_config_effective_phase4_mode(&config) != modes[i]
            || !unchanged(&config, before)) return 0;
    }
    return 1;
}

static int check_merge(enum msconnector_phase4_mode parent_mode,
    enum msconnector_phase4_mode child_mode,
    enum msconnector_phase4_mode expected)
{
    msconnector_config parent = {0}, child = {0}, merged = {0};
    msconnector_config_init(&parent);
    msconnector_config_init(&child);
    parent.phase4_mode = parent_mode;
    child.phase4_mode = child_mode;
    unsigned char parent_before[sizeof(parent)], child_before[sizeof(child)];
    memcpy(parent_before, &parent, sizeof(parent));
    memcpy(child_before, &child, sizeof(child));
    /* Resolve the child first: eager defaulting here would destroy inheritance. */
    (void)msc_config_effective_phase4_mode(&child);
    if (!msconnector_config_merge(&merged, &parent, &child)) return 0;
    unsigned char merged_before[sizeof(merged)];
    memcpy(merged_before, &merged, sizeof(merged));
    return merged.phase4_mode == expected
        && msc_config_effective_phase4_mode(&merged) == expected
        && unchanged(&parent, parent_before)
        && unchanged(&child, child_before)
        && unchanged(&merged, merged_before);
}

int main(int argc, char **argv)
{
    int passed = 0;
    if (argc != 2) return 2;
    if (strcmp(argv[1], "unmerged-default") == 0) {
        passed = check_unmerged_default();
    } else if (strcmp(argv[1], "explicit-modes") == 0) {
        passed = check_explicit_modes();
    } else if (strcmp(argv[1], "inheritance") == 0) {
        passed = check_merge(MSCONNECTOR_PHASE4_MODE_SAFE,
            MSCONNECTOR_PHASE4_MODE_UNSET, MSCONNECTOR_PHASE4_MODE_SAFE)
            && check_merge(MSCONNECTOR_PHASE4_MODE_STRICT,
                MSCONNECTOR_PHASE4_MODE_UNSET, MSCONNECTOR_PHASE4_MODE_STRICT);
    } else if (strcmp(argv[1], "explicit-off-override") == 0) {
        passed = check_merge(MSCONNECTOR_PHASE4_MODE_SAFE,
            MSCONNECTOR_PHASE4_MODE_OFF, MSCONNECTOR_PHASE4_MODE_OFF)
            && check_merge(MSCONNECTOR_PHASE4_MODE_STRICT,
                MSCONNECTOR_PHASE4_MODE_OFF, MSCONNECTOR_PHASE4_MODE_OFF);
    } else if (strcmp(argv[1], "merged-default") == 0) {
        passed = check_merge(MSCONNECTOR_PHASE4_MODE_UNSET,
            MSCONNECTOR_PHASE4_MODE_UNSET, MSCONNECTOR_PHASE4_MODE_OFF);
    } else {
        return 2;
    }
    if (!passed) fprintf(stderr, "Apache phase4 config contract failed: %s\n", argv[1]);
    return passed ? 0 : 1;
}
