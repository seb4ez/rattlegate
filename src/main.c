#include "rattlegate.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static void print_text_findings(const RgFindingList *list) {
    if (list->count == 0) {
        puts("RattleGate: PASS (0 findings)");
        return;
    }
    for (size_t i = 0; i < list->count; ++i) {
        const RgFinding *f = &list->items[i];
        char sev_up[16];
        size_t k = 0;
        for (; f->severity[k] && k + 1 < sizeof(sev_up); ++k) {
            sev_up[k] = (char)toupper((unsigned char)f->severity[k]);
        }
        sev_up[k] = '\0';
        if (f->symbol[0]) {
            printf("%-7s %s %s:%d [%s] — %s\n", sev_up, f->rule_id, f->path, f->line, f->symbol, f->message);
        } else {
            printf("%-7s %s %s:%d — %s\n", sev_up, f->rule_id, f->path, f->line, f->message);
        }
    }
    size_t errs = rg_findings_error_count(list);
    size_t warns = rg_findings_warning_count(list);
    printf("\nRattleGate: %s (%zu errors, %zu warnings)\n",
           errs > 0 ? "BLOCKED" : "PASS_WITH_WARNINGS", errs, warns);
}

static void print_json_findings(FILE *fp, const RgFindingList *list) {
    fputs("[\n", fp);
    for (size_t i = 0; i < list->count; ++i) {
        const RgFinding *f = &list->items[i];
        fputs("  {\"rule_id\": ", fp); rg_json_write_escaped(fp, f->rule_id);
        fputs(", \"severity\": ", fp); rg_json_write_escaped(fp, f->severity);
        fputs(", \"path\": ", fp); rg_json_write_escaped(fp, f->path);
        fprintf(fp, ", \"line\": %d, \"symbol\": ", f->line); rg_json_write_escaped(fp, f->symbol);
        fputs(", \"message\": ", fp); rg_json_write_escaped(fp, f->message);
        fputs("}", fp);
        if (i + 1 < list->count) fputc(',', fp);
        fputc('\n', fp);
    }
    fputs("]\n", fp);
}

static void print_sarif(FILE *fp, const RgFindingList *list) {
    fputs("{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n", fp);
    fputs("  \"version\": \"2.1.0\",\n  \"runs\": [{\n", fp);
    fputs("    \"tool\": {\"driver\": {\"name\": \"RattleGate\", \"version\": \"", fp);
    fputs(RATTLEGATE_VERSION, fp);
    fputs("\", \"informationUri\": \"https://github.com/seb4ez/rattlegate\"}},\n", fp);
    fputs("    \"results\": [\n", fp);
    for (size_t i = 0; i < list->count; ++i) {
        const RgFinding *f = &list->items[i];
        fputs("      {\"ruleId\": ", fp); rg_json_write_escaped(fp, f->rule_id);
        fputs(", \"level\": ", fp); rg_json_write_escaped(fp, strcmp(f->severity, "error") == 0 ? "error" : "warning");
        fputs(", \"message\": {\"text\": ", fp); rg_json_write_escaped(fp, f->message);
        fputs("}, \"locations\": [{\"physicalLocation\": {\"artifactLocation\": {\"uri\": ", fp);
        rg_json_write_escaped(fp, f->path);
        fprintf(fp, "}, \"region\": {\"startLine\": %d}}}]}", f->line > 0 ? f->line : 1);
        if (i + 1 < list->count) fputc(',', fp);
        fputc('\n', fp);
    }
    fputs("    ]\n  }]\n}\n", fp);
}

static void print_manifest(FILE *fp, const RgScanReport *rep) {
    size_t errs = rg_findings_error_count(&rep->findings);
    size_t warns = rg_findings_warning_count(&rep->findings);
    fputs("{\n  \"schema\": \"rattlegate-manifest/v1\",\n  \"version\": \"", fp);
    fputs(RATTLEGATE_VERSION, fp);
    fputs("\",\n  \"root\": ", fp); rg_json_write_escaped(fp, rep->root);
    fprintf(fp, ",\n  \"passed\": %s,\n", errs == 0 ? "true" : "false");
    fprintf(fp, "  \"summary\": {\"files_scanned\": %zu, \"rt_files\": %zu, \"antt_files\": %zu, \"bazel_files\": %zu, \"errors\": %zu, \"warnings\": %zu},\n",
            rep->files_scanned, rep->rt_files, rep->antt_files, rep->bazel_files, errs, warns);
    fputs("  \"file_sha256\": {\n", fp);
    for (size_t i = 0; i < rep->hash_count; ++i) {
        fputs("    ", fp); rg_json_write_escaped(fp, rep->hashes[i].rel_path);
        fputs(": ", fp); rg_json_write_escaped(fp, rep->hashes[i].sha256_hex);
        if (i + 1 < rep->hash_count) fputc(',', fp);
        fputc('\n', fp);
    }
    fputs("  },\n  \"findings\": ", fp);
    print_json_findings(fp, &rep->findings);
    fputs("}\n", fp);
}

/* Minimal single-line JSON-RPC 2.0 stdio MCP server for initialize / tools/list / tools/call */
static bool extract_json_string(const char *json, const char *key, char *dst, size_t dst_sz) {
    char pat[128];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn < 0 || (size_t)pn >= sizeof(pat)) return false;
    const char *search = json;
    const char *p = NULL;
    while ((p = strstr(search, pat)) != NULL) {
        const char *after = p + strlen(pat);
        while (*after && isspace((unsigned char)*after)) after++;
        if (*after == ':') {
            after++;
            while (*after && isspace((unsigned char)*after)) after++;
            if (*after == '"') {
                p = after + 1;
                break;
            }
        }
        search = p + strlen(pat);
    }
    if (!p) return false;
    size_t w = 0;
    while (*p && *p != '"' && w + 1 < dst_sz) {
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
                case 'n': dst[w++] = '\n'; break;
                case 'r': dst[w++] = '\r'; break;
                case 't': dst[w++] = '\t'; break;
                case 'b': dst[w++] = '\b'; break;
                case 'f': dst[w++] = '\f'; break;
                default:  dst[w++] = *p;   break;
            }
            p++;
        } else {
            dst[w++] = *p++;
        }
    }
    dst[w] = '\0';
    return (*p == '"');
}

static int run_mcp_stdio(void) {
    char line[8192];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            int ch;
            while ((ch = fgetc(stdin)) != EOF && ch != '\n') {}
            puts("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"Request line too long\"}}");
            fflush(stdout);
            continue;
        }
        char method[64] = {0};
        if (!extract_json_string(line, "method", method, sizeof(method))) continue;
        if (strcmp(method, "notifications/initialized") == 0) continue;

        /* Extract numeric id (default 1) */
        int id = 1;
        const char *idp = strstr(line, "\"id\"");
        if (idp) {
            const char *col = strchr(idp, ':');
            if (col) id = atoi(col + 1);
        }

        if (strcmp(method, "initialize") == 0) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"protocolVersion\":\"2024-11-05\","
                   "\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"rattlegate\",\"version\":\"%s\"}}}\n",
                   id, RATTLEGATE_VERSION);
        } else if (strcmp(method, "tools/list") == 0) {
            printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"tools\":["
                   "{\"name\":\"rattlegate_scan\",\"description\":\"Scan a Rattle repository (.rt, .antt, BUILD.bazel, stale caches).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},"
                   "{\"name\":\"rattlegate_explain_rule\",\"description\":\"Explain a RattleGate rule ID.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"rule_id\":{\"type\":\"string\"}},\"required\":[\"rule_id\"]}}"
                   "]}}\n", id);
        } else if (strcmp(method, "tools/call") == 0) {
            char tname[64] = {0};
            extract_json_string(line, "name", tname, sizeof(tname));
            if (strcmp(tname, "rattlegate_explain_rule") == 0) {
                char rid[32] = {0};
                extract_json_string(line, "rule_id", rid, sizeof(rid));
                const RgRuleSpec *sp = rg_rule_find(rid);
                if (sp) {
                    char msg[512];
                    snprintf(msg, sizeof(msg), "%s (%s): %s | Fix: %s", sp->rule_id, sp->name, sp->summary, sp->remediation);
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":", id);
                    rg_json_write_escaped(stdout, msg);
                    puts("}],\"isError\":false}}");
                } else {
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Unknown rule\"}],\"isError\":true}}\n", id);
                }
            } else if (strcmp(tname, "rattlegate_scan") == 0) {
                char spath[512] = {0};
                extract_json_string(line, "path", spath, sizeof(spath));
                RgScanReport rep;
                rg_scan_report_init(&rep, spath);
                if (rg_scan_path(spath, &rep)) {
                    char summary[256];
                    snprintf(summary, sizeof(summary),
                             "passed=%s files=%zu errors=%zu warnings=%zu",
                             rg_findings_error_count(&rep.findings) == 0 ? "true" : "false",
                             rep.files_scanned,
                             rg_findings_error_count(&rep.findings),
                             rg_findings_warning_count(&rep.findings));
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":", id);
                    rg_json_write_escaped(stdout, summary);
                    puts("}],\"isError\":false}}");
                } else {
                    printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Path not found\"}],\"isError\":true}}\n", id);
                }
                rg_scan_report_free(&rep);
            } else {
                printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"error\":{\"code\":-32601,\"message\":\"Unknown tool\"}}\n", id);
            }
        } else {
            printf("{\"jsonrpc\":\"2.0\",\"id\":%d,\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}\n", id);
        }
        fflush(stdout);
    }
    return 0;
}

static void print_usage(void) {
    printf("RattleGate %s (C11 zero-dependency)\n"
           "Usage:\n"
           "  rattlegate scan <path> [--format text|json|sarif|manifest] [--hook]\n"
           "  rattlegate diff <old.rt> <new.rt> [--emit-antt-project <dir>] [--format text|json|sarif] [--hook]\n"
           "  rattlegate explain <rule_id|all>\n"
           "  rattlegate mcp\n"
           "  rattlegate --version\n", RATTLEGATE_VERSION);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }
    if (strcmp(argv[1], "--version") == 0) {
        printf("rattlegate %s\n", RATTLEGATE_VERSION);
        return 0;
    }
    if (strcmp(argv[1], "mcp") == 0) {
        return run_mcp_stdio();
    }
    if (strcmp(argv[1], "explain") == 0) {
        if (argc < 3) { print_usage(); return 1; }
        if (strcmp(argv[2], "all") == 0) {
            size_t n = 0;
            const RgRuleSpec *all = rg_rules_all(&n);
            for (size_t i = 0; i < n; ++i) {
                printf("%s (%s) %s: %s\n", all[i].rule_id, all[i].severity, all[i].name, all[i].summary);
            }
            return 0;
        }
        const RgRuleSpec *sp = rg_rule_find(argv[2]);
        if (!sp) { fprintf(stderr, "Unknown rule: %s\n", argv[2]); return 1; }
        printf("%s — %s [%s | %s]\nSummary:     %s\nRemediation: %s\nReference:   %s\n",
               sp->rule_id, sp->name, sp->severity, sp->category, sp->summary, sp->remediation, sp->reference);
        return 0;
    }
    if (strcmp(argv[1], "scan") == 0) {
        if (argc < 3) { print_usage(); return 1; }
        const char *target = argv[2];
        const char *fmt = "text";
        bool hook = false;
        for (int i = 3; i < argc; ++i) {
            if (strcmp(argv[i], "--format") == 0) {
                if (i + 1 >= argc) { fprintf(stderr, "rattlegate scan: missing value for --format\n"); return 1; }
                fmt = argv[++i];
            } else if (strcmp(argv[i], "--hook") == 0) {
                hook = true;
            }
        }
        if (strcmp(fmt, "text") != 0 && strcmp(fmt, "json") != 0 &&
            strcmp(fmt, "sarif") != 0 && strcmp(fmt, "manifest") != 0) {
            fprintf(stderr, "rattlegate scan: unknown format: %s\n", fmt);
            return 1;
        }
        RgScanReport rep;
        rg_scan_report_init(&rep, target);
        if (!rg_scan_path(target, &rep)) {
            fprintf(stderr, "rattlegate: path not found: %s\n", target);
            rg_scan_report_free(&rep);
            return 1;
        }
        if (strcmp(fmt, "json") == 0) print_json_findings(stdout, &rep.findings);
        else if (strcmp(fmt, "sarif") == 0) print_sarif(stdout, &rep.findings);
        else if (strcmp(fmt, "manifest") == 0) print_manifest(stdout, &rep);
        else print_text_findings(&rep.findings);

        int rc = (rg_findings_error_count(&rep.findings) > 0) ? (hook ? 2 : 1) : 0;
        rg_scan_report_free(&rep);
        return rc;
    }
    if (strcmp(argv[1], "diff") == 0) {
        if (argc < 4) { print_usage(); return 1; }
        const char *old_p = argv[2];
        const char *new_p = argv[3];
        const char *fmt = "text";
        const char *antt_dir = NULL;
        bool hook = false;
        for (int i = 4; i < argc; ++i) {
            if (strcmp(argv[i], "--format") == 0) {
                if (i + 1 >= argc) { fprintf(stderr, "rattlegate diff: missing value for --format\n"); return 1; }
                fmt = argv[++i];
            } else if (strcmp(argv[i], "--emit-antt-project") == 0) {
                if (i + 1 >= argc) { fprintf(stderr, "rattlegate diff: missing value for --emit-antt-project\n"); return 1; }
                antt_dir = argv[++i];
            } else if (strcmp(argv[i], "--hook") == 0) {
                hook = true;
            }
        }
        if (strcmp(fmt, "text") != 0 && strcmp(fmt, "json") != 0 && strcmp(fmt, "sarif") != 0) {
            fprintf(stderr, "rattlegate diff: unknown format: %s\n", fmt);
            return 1;
        }
        size_t olen = 0, nlen = 0;
        char *osrc = rg_read_file_bounded(old_p, &olen);
        char *nsrc = rg_read_file_bounded(new_p, &nlen);
        if (!osrc || !nsrc) {
            fprintf(stderr, "rattlegate diff: could not read input files\n");
            free(osrc); free(nsrc);
            return 1;
        }
        RgDiffReport drep;
        rg_diff_report_init(&drep);
        rg_diff_rattle_sources(osrc, olen, nsrc, nlen, new_p, &drep);
        if (antt_dir) {
            rg_write_antt_project(&drep, antt_dir, "rattlegate_refinement");
        }
        if (strcmp(fmt, "json") == 0) print_json_findings(stdout, &drep.findings);
        else if (strcmp(fmt, "sarif") == 0) print_sarif(stdout, &drep.findings);
        else print_text_findings(&drep.findings);

        int rc = (rg_findings_error_count(&drep.findings) > 0) ? (hook ? 2 : 1) : 0;
        rg_diff_report_free(&drep);
        free(osrc); free(nsrc);
        return rc;
    }
    print_usage();
    return 1;
}
