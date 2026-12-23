#ifndef RATTLEGATE_H
#define RATTLEGATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define RATTLEGATE_VERSION "0.1.0"
#define RG_MAX_FILE_BYTES  (16u * 1024u * 1024u)
#define RG_MAX_WALK_DEPTH  32

typedef struct {
    const char *rule_id;
    const char *name;
    const char *severity;   /* "error" | "warning" */
    const char *category;   /* "contract_trap" | "tcb_escape" | "refinement_diff" */
    const char *summary;
    const char *remediation;
    const char *reference;
} RgRuleSpec;

typedef struct {
    char rule_id[16];
    char severity[16];
    char path[512];
    int line;
    char symbol[128];
    char message[512];
    char snippet[128];
} RgFinding;

typedef struct {
    RgFinding *items;
    size_t count;
    size_t cap;
} RgFindingList;

typedef struct {
    char rel_path[512];
    char sha256_hex[65];
} RgFileHash;

typedef struct {
    char root[512];
    size_t files_scanned;
    size_t rt_files;
    size_t antt_files;
    size_t bazel_files;
    RgFindingList findings;
    RgFileHash *hashes;
    size_t hash_count;
    size_t hash_cap;
} RgScanReport;

typedef struct {
    char kind[16]; /* "requires" | "ensures" */
    char body[1024];
    int line;
} RgClause;

typedef struct {
    char name[128];
    int line;
    char effect[32]; /* "total" | "never_panics" | "default" | "partial" | "unconfined" */
    bool is_unsafe;
    char params_raw[512];
    char return_type[128];
    RgClause *clauses;
    size_t clause_count;
    size_t clause_cap;
} RgFnInfo;

typedef struct {
    char name[128];
    char value[128];
    int line;
} RgConstInfo;

typedef struct {
    char fn_name[128];
    char path[512];
    int line;
    char old_req[1024];
    char new_req[1024];
    char old_ens[1024];
    char new_ens[1024];
    char reasons[256];
} RgObligation;

typedef struct {
    RgFindingList findings;
    RgObligation *obligations;
    size_t ob_count;
    size_t ob_cap;
} RgDiffReport;

/* sha256.c */
void rg_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]);

/* rules.c */
const RgRuleSpec *rg_rules_all(size_t *out_count);
const RgRuleSpec *rg_rule_find(const char *rule_id);

/* analyzer.c */
void rg_findings_init(RgFindingList *list);
void rg_findings_free(RgFindingList *list);
void rg_findings_push(RgFindingList *list, const char *rule_id, const char *severity,
                      const char *path, int line, const char *symbol,
                      const char *message, const char *snippet);
size_t rg_findings_error_count(const RgFindingList *list);
size_t rg_findings_warning_count(const RgFindingList *list);

void rg_scan_report_init(RgScanReport *rep, const char *root);
void rg_scan_report_free(RgScanReport *rep);
void rg_analyze_rattle_source(const char *src, size_t len, const char *path, RgFindingList *out);
void rg_analyze_antt_source(const char *src, size_t len, const char *path, RgFindingList *out);
void rg_analyze_bazel_source(const char *src, size_t len, const char *path, RgFindingList *out);
bool rg_scan_path(const char *target_path, RgScanReport *rep);
char *rg_read_file_bounded(const char *path, size_t *out_len);
char *rg_strip_rattle_comments(const char *src, size_t len);

/* refinement.c */
void rg_diff_report_init(RgDiffReport *rep);
void rg_diff_report_free(RgDiffReport *rep);
void rg_diff_rattle_sources(const char *old_src, size_t old_len,
                            const char *new_src, size_t new_len,
                            const char *path, RgDiffReport *out);
bool rg_write_antt_project(const RgDiffReport *rep, const char *out_dir, const char *project_name);

/* JSON / output helpers in main.c or shared */
void rg_json_write_escaped(FILE *fp, const char *s);

#endif /* RATTLEGATE_H */
