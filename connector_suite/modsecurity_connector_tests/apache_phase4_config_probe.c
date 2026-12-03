/* Exercise real Common configuration semantics with Apache's runtime resolver.
 * No Apache runtime or APR operation is simulated by this bounded probe. */
#include <stdio.h>
#include <string.h>
#include <apr_pools.h>
#include "msc_config.h"

static int unchanged(const msconnector_config *config,
    const msconnector_config *before)
{
    const int members_unchanged[] = {
        config->enable == before->enable,
        config->use_error_log == before->use_error_log,
        config->rules_inline == before->rules_inline,
        config->rules_file == before->rules_file,
        config->rules_remote_key == before->rules_remote_key,
        config->rules_remote_url == before->rules_remote_url,
        config->transaction_id == before->transaction_id,
        config->transaction_id_expr == before->transaction_id_expr,
        config->phase4_mode == before->phase4_mode,
        config->phase4_log_path == before->phase4_log_path,
        config->late_intervention_timeout_ms == before->late_intervention_timeout_ms,
        config->default_block_status == before->default_block_status,
        config->default_error_status == before->default_error_status,
        config->unsupported_status == before->unsupported_status
    };
    for (size_t i = 0; i < sizeof(members_unchanged) / sizeof(members_unchanged[0]); ++i) {
        if (!members_unchanged[i]) return 0;
    }
    return 1;
}

static int check_unmerged_default(void)
{
    msconnector_config config = {0};
    msconnector_config_init(&config);
    const msconnector_config before = config;
    return config.phase4_mode == MSCONNECTOR_PHASE4_MODE_UNSET
        && msc_config_effective_phase4_mode(&config) == MSCONNECTOR_PHASE4_MODE_OFF
        && unchanged(&config, &before);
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
        const msconnector_config before = config;
        if (msc_config_effective_phase4_mode(&config) != modes[i]
            || !unchanged(&config, &before)) return 0;
    }
    return 1;
}

static int check_merge(enum msconnector_phase4_mode parent_mode,
    enum msconnector_phase4_mode child_mode,
    enum msconnector_phase4_mode expected)
{
    msconnector_config parent = {0};
    msconnector_config child = {0};
    msconnector_config merged = {0};
    msconnector_config_init(&parent);
    msconnector_config_init(&child);
    parent.phase4_mode = parent_mode;
    child.phase4_mode = child_mode;
    const msconnector_config parent_before = parent;
    const msconnector_config child_before = child;
    /* Resolve the child first: eager defaulting here would destroy inheritance. */
    (void)msc_config_effective_phase4_mode(&child);
    if (!msconnector_config_merge(&merged, &parent, &child)) return 0;
    const msconnector_config merged_before = merged;
    return merged.phase4_mode == expected
        && msc_config_effective_phase4_mode(&merged) == expected
        && unchanged(&parent, &parent_before)
        && unchanged(&child, &child_before)
        && unchanged(&merged, &merged_before);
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
