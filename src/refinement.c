#include "rattlegate.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int effect_rank(const char *eff) {
    if (strcmp(eff, "total") == 0) return 3;
    if (strcmp(eff, "never_panics") == 0) return 2;
    if (strcmp(eff, "default") == 0) return 1;
    return 0; /* partial / unconfined */
}

static void normalize_ws(const char *src, size_t len, char *dst, size_t dst_sz) {
    size_t w = 0;
    bool prev_sp = true;
    for (size_t i = 0; i < len && w + 1 < dst_sz; ++i) {
        if (isspace((unsigned char)src[i])) {
            if (!prev_sp) {
                dst[w++] = ' ';
                prev_sp = true;
            }
        } else {
            dst[w++] = src[i];
            prev_sp = false;
        }
    }
    if (w > 0 && dst[w - 1] == ' ') w--;
    dst[w] = '\0';
}

static bool is_id_ch(unsigned char c) { return isalnum(c) || c == '_'; }

static bool word_at(const char *s, size_t len, size_t pos, const char *w) {
    size_t wl = strlen(w);
    if (pos + wl > len) return false;
    if (pos > 0 && is_id_ch((unsigned char)s[pos - 1])) return false;
    if (memcmp(s + pos, w, wl) != 0) return false;
    if (pos + wl < len && is_id_ch((unsigned char)s[pos + wl])) return false;
    return true;
}

static int line_of(const char *s, size_t pos) {
    int ln = 1;
    for (size_t i = 0; i < pos; ++i) if (s[i] == '\n') ln++;
    return ln;
}

static bool find_bal(const char *s, size_t len, size_t open_pos, char o, char c,
                     size_t *is, size_t *il, size_t *end) {
    if (open_pos >= len || s[open_pos] != o) return false;
    int d = 0;
    for (size_t i = open_pos; i < len; ++i) {
        if (s[i] == o) d++;
        else if (s[i] == c) {
            d--;
            if (d == 0) { *is = open_pos + 1; *il = i - (open_pos + 1); *end = i + 1; return true; }
        }
    }
    return false;
}

typedef struct {
    char name[128];
    int line;
    char effect[32];
    char req_joined[1024];
    char ens_joined[1024];
    bool has_req;
    bool has_ens;
} MiniFn;

typedef struct {
    char name[128];
    char value[128];
    int line;
} MiniConst;

static void append_clause(char *dst, size_t dst_sz, const char *clause, bool *has_any) {
    if (!clause[0]) return;
    if (!*has_any) {
        snprintf(dst, dst_sz, "%s", clause);
        *has_any = true;
    } else {
        size_t cur = strlen(dst);
        if (cur + 10 < dst_sz) {
            snprintf(dst + cur, dst_sz - cur, " \xc3\x97 (%s)", clause);
        }
    }
}

static void extract_summary(const char *src, size_t len,
                            MiniFn **out_fns, size_t *out_fn_n,
                            MiniConst **out_cs, size_t *out_c_n) {
    *out_fns = NULL; *out_fn_n = 0;
    *out_cs = NULL; *out_c_n = 0;
    size_t fcap = 0, ccap = 0;

    char crate_def[32] = "default";
    if (strstr(src, "#![total]")) snprintf(crate_def, sizeof(crate_def), "total");
    else if (strstr(src, "#![never_panics]")) snprintf(crate_def, sizeof(crate_def), "never_panics");

    /* Extract const NAME: T = VAL; */
    for (size_t i = 0; i < len; ++i) {
        if (!word_at(src, len, i, "const")) continue;
        size_t j = i + 5;
        while (j < len && isspace((unsigned char)src[j])) j++;
        if (j >= len || !isupper((unsigned char)src[j])) continue;
        size_t ns = j;
        while (j < len && is_id_ch((unsigned char)src[j])) j++;
        size_t nl = j - ns;
        const char *sc = memchr(src + j, ';', len - j);
        const char *eq = memchr(src + j, '=', len - j);
        const char *col = memchr(src + j, ':', len - j);
        if (!sc || !eq || !col || col > eq || eq > sc) continue;
        if (*out_c_n == ccap) {
            ccap = ccap ? ccap * 2 : 16;
            MiniConst *tmp_c = realloc(*out_cs, ccap * sizeof(MiniConst));
            if (!tmp_c) break;
            *out_cs = tmp_c;
        }
        MiniConst *mc = &(*out_cs)[(*out_c_n)++];
        memset(mc, 0, sizeof(*mc));
        size_t cn = nl < sizeof(mc->name) - 1 ? nl : sizeof(mc->name) - 1;
        memcpy(mc->name, src + ns, cn);
        normalize_ws(eq + 1, (size_t)(sc - (eq + 1)), mc->value, sizeof(mc->value));
        mc->line = line_of(src, ns);
    }

    /* Extract functions */
    for (size_t i = 0; i < len; ++i) {
        if (!word_at(src, len, i, "fn")) continue;
        size_t j = i + 2;
        while (j < len && isspace((unsigned char)src[j])) j++;
        if (j >= len || (!isalpha((unsigned char)src[j]) && src[j] != '_')) continue;
        size_t ns = j;
        while (j < len && is_id_ch((unsigned char)src[j])) j++;
        size_t nl = j - ns;

        while (j < len && isspace((unsigned char)src[j])) j++;
        if (j < len && src[j] == '<') {
            int gd = 0;
            while (j < len) {
                if (src[j] == '<') gd++;
                else if (src[j] == '>') { gd--; if (gd == 0) { j++; break; } }
                j++;
            }
        }
        while (j < len && isspace((unsigned char)src[j])) j++;
        if (j >= len || src[j] != '(') continue;

        size_t ps, pl, pos;
        if (!find_bal(src, len, j, '(', ')', &ps, &pl, &pos)) continue;

        if (*out_fn_n == fcap) {
            fcap = fcap ? fcap * 2 : 16;
            MiniFn *tmp_f = realloc(*out_fns, fcap * sizeof(MiniFn));
            if (!tmp_f) break;
            *out_fns = tmp_f;
        }
        MiniFn *fn = &(*out_fns)[(*out_fn_n)++];
        memset(fn, 0, sizeof(*fn));
        size_t fnl = nl < sizeof(fn->name) - 1 ? nl : sizeof(fn->name) - 1;
        memcpy(fn->name, src + ns, fnl);
        fn->line = line_of(src, ns);
        snprintf(fn->effect, sizeof(fn->effect), "%s", crate_def);

        size_t back = (i > 200) ? i - 200 : 0;
        for (size_t b = i; b > back; --b) {
            if (src[b - 1] == ';' || src[b - 1] == '}') { back = b; break; }
        }
        char pre[204];
        size_t plen = (i - back < sizeof(pre) - 1) ? (i - back) : (sizeof(pre) - 1);
        memcpy(pre, src + back, plen);
        pre[plen] = '\0';
        if (strstr(pre, "#[partial]")) snprintf(fn->effect, sizeof(fn->effect), "partial");
        else if (strstr(pre, "#[unconfined]")) snprintf(fn->effect, sizeof(fn->effect), "unconfined");
        else if (strstr(pre, "#[total]")) snprintf(fn->effect, sizeof(fn->effect), "total");
        else if (strstr(pre, "#[never_panics]")) snprintf(fn->effect, sizeof(fn->effect), "never_panics");

        while (pos < len && src[pos] != '{' && src[pos] != ';') {
            if (word_at(src, len, pos, "requires") || word_at(src, len, pos, "ensures")) break;
            pos++;
        }
        while (pos < len) {
            while (pos < len && isspace((unsigned char)src[pos])) pos++;
            bool is_req = false;
            if (word_at(src, len, pos, "requires")) { is_req = true; pos += 8; }
            else if (word_at(src, len, pos, "ensures")) { is_req = false; pos += 7; }
            else break;
            while (pos < len && isspace((unsigned char)src[pos])) pos++;
            if (pos < len && (isalpha((unsigned char)src[pos]) || src[pos] == '_')) {
                while (pos < len && is_id_ch((unsigned char)src[pos])) pos++;
                while (pos < len && isspace((unsigned char)src[pos])) pos++;
            }
            size_t cs, cl, ce;
            if (!find_bal(src, len, pos, '{', '}', &cs, &cl, &ce)) break;
            char norm[512];
            normalize_ws(src + cs, cl, norm, sizeof(norm));
            if (is_req) append_clause(fn->req_joined, sizeof(fn->req_joined), norm, &fn->has_req);
            else append_clause(fn->ens_joined, sizeof(fn->ens_joined), norm, &fn->has_ens);
            pos = ce;
        }
    }
}

void rg_diff_report_init(RgDiffReport *rep) {
    memset(rep, 0, sizeof(*rep));
    rg_findings_init(&rep->findings);
}

void rg_diff_report_free(RgDiffReport *rep) {
    rg_findings_free(&rep->findings);
    free(rep->obligations);
    rep->obligations = NULL;
    rep->ob_count = 0;
    rep->ob_cap = 0;
}

void rg_diff_rattle_sources(const char *old_src, size_t old_len,
                            const char *new_src, size_t new_len,
                            const char *path, RgDiffReport *out) {
    char *old_clean = rg_strip_rattle_comments(old_src, old_len);
    char *new_clean = rg_strip_rattle_comments(new_src, new_len);
    if (!old_clean || !new_clean) {
        free(old_clean);
        free(new_clean);
        return;
    }

    MiniFn *old_fns = NULL, *new_fns = NULL;
    MiniConst *old_cs = NULL, *new_cs = NULL;
    size_t old_fn_n = 0, new_fn_n = 0, old_c_n = 0, new_c_n = 0;

    extract_summary(old_clean, old_len, &old_fns, &old_fn_n, &old_cs, &old_c_n);
    extract_summary(new_clean, new_len, &new_fns, &new_fn_n, &new_cs, &new_c_n);

    /* DF005: Check `const X` value change referenced as `types.X` */
    for (size_t i = 0; i < new_c_n; ++i) {
        for (size_t j = 0; j < old_c_n; ++j) {
            if (strcmp(new_cs[i].name, old_cs[j].name) == 0 &&
                strcmp(new_cs[i].value, old_cs[j].value) != 0) {
                char needle[140];
                snprintf(needle, sizeof(needle), "types.%s", new_cs[i].name);
                for (size_t f = 0; f < new_fn_n; ++f) {
                    if (strstr(new_fns[f].req_joined, needle) || strstr(new_fns[f].ens_joined, needle)) {
                        char msg[256];
                        snprintf(msg, sizeof(msg),
                                 "Constant `const %.40s` changed `%.32s` -> `%.32s` while `%.40s` cites `%.48s`.",
                                 new_cs[i].name, old_cs[j].value, new_cs[i].value, new_fns[f].name, needle);
                        rg_findings_push(&out->findings, "DF005", "error", path, new_cs[i].line,
                                         new_fns[f].name, msg, needle);
                    }
                }
            }
        }
    }

    for (size_t i = 0; i < old_fn_n; ++i) {
        MiniFn *ofn = &old_fns[i];
        MiniFn *nfn = NULL;
        for (size_t j = 0; j < new_fn_n; ++j) {
            if (strcmp(new_fns[j].name, ofn->name) == 0) { nfn = &new_fns[j]; break; }
        }
        if (!nfn) continue;

        char reasons[256] = {0};
        bool needs_ob = false;

        if (effect_rank(nfn->effect) < effect_rank(ofn->effect)) {
            char msg[256];
            snprintf(msg, sizeof(msg), "Effect guarantee on `%s` downgraded: `%s` -> `%s`.",
                     ofn->name, ofn->effect, nfn->effect);
            rg_findings_push(&out->findings, "DF003", "error", path, nfn->line, ofn->name, msg, nfn->effect);
            snprintf(reasons, sizeof(reasons), "effect downgraded");
            needs_ob = true;
        }
        if (ofn->has_ens && !nfn->has_ens) {
            char msg[256];
            snprintf(msg, sizeof(msg), "All `ensures` contracts were stripped from `%s`.", ofn->name);
            rg_findings_push(&out->findings, "DF004", "error", path, nfn->line, ofn->name, msg, ofn->name);
            needs_ob = true;
        } else if (strcmp(ofn->ens_joined, nfn->ens_joined) != 0) {
            char msg[256];
            snprintf(msg, sizeof(msg), "`ensures` on `%s` changed; must prove `old_requires → new_ensures → old_ensures`.",
                     ofn->name);
            rg_findings_push(&out->findings, "DF002", "error", path, nfn->line, ofn->name, msg, ofn->ens_joined);
            needs_ob = true;
        }
        if (strcmp(ofn->req_joined, nfn->req_joined) != 0 && nfn->has_req) {
            char msg[256];
            snprintf(msg, sizeof(msg), "`requires` on `%s` changed; must prove `old_requires → new_requires`.",
                     ofn->name);
            rg_findings_push(&out->findings, "DF001", "error", path, nfn->line, ofn->name, msg, nfn->req_joined);
            needs_ob = true;
        }

        if (needs_ob) {
            if (out->ob_count == out->ob_cap) {
                size_t nc = out->ob_cap ? out->ob_cap * 2 : 8;
                RgObligation *nob = realloc(out->obligations, nc * sizeof(RgObligation));
                if (nob) { out->obligations = nob; out->ob_cap = nc; }
            }
            if (out->ob_count < out->ob_cap) {
                RgObligation *ob = &out->obligations[out->ob_count++];
                memset(ob, 0, sizeof(*ob));
                snprintf(ob->fn_name, sizeof(ob->fn_name), "%s", nfn->name);
                snprintf(ob->path, sizeof(ob->path), "%s", path);
                ob->line = nfn->line;
                snprintf(ob->old_req, sizeof(ob->old_req), "%s", ofn->has_req ? ofn->req_joined : "Unit {0}");
                snprintf(ob->new_req, sizeof(ob->new_req), "%s", nfn->has_req ? nfn->req_joined : "Unit {0}");
                snprintf(ob->old_ens, sizeof(ob->old_ens), "%s", ofn->has_ens ? ofn->ens_joined : "Unit {0}");
                snprintf(ob->new_ens, sizeof(ob->new_ens), "%s", nfn->has_ens ? nfn->ens_joined : "Unit {0}");
                snprintf(ob->reasons, sizeof(ob->reasons), "%s", reasons[0] ? reasons : "contract modified");
            }
        }
    }

    free(old_fns);
    free(new_fns);
    free(old_cs);
    free(new_cs);
    free(old_clean);
    free(new_clean);
}

bool rg_write_antt_project(const RgDiffReport *rep, const char *out_dir, const char *project_name) {
    mkdir(out_dir, 0755);
    char proj_path[1024], lib_path[1024];
    int pn = snprintf(proj_path, sizeof(proj_path), "%s/antt-project.json", out_dir);
    int ln = snprintf(lib_path, sizeof(lib_path), "%s/Lib.antt", out_dir);
    if (pn < 0 || (size_t)pn >= sizeof(proj_path) || ln < 0 || (size_t)ln >= sizeof(lib_path)) {
        return false;
    }

    FILE *pf = fopen(proj_path, "wb");
    if (!pf) return false;
    fputs("{\n  \"name\": ", pf);
    rg_json_write_escaped(pf, project_name ? project_name : "rattlegate_refinement");
    fputs(",\n  \"src\": \".\",\n  \"native-extensions\": [\"nat\"]\n}\n", pf);
    bool pf_ok = !ferror(pf);
    if (fclose(pf) != 0) pf_ok = false;
    if (!pf_ok) return false;

    FILE *lf = fopen(lib_path, "wb");
    if (!lf) return false;
    fprintf(lf,
            "-- Auto-generated by RattleGate %s (%s)\n"
            "-- Run clean-cache check: rm -rf .cache && antt check --allow-holes Lib.antt\n\n"
            "abbrev pub SemVerRefines : Type 0 \xe2\x86\x92 Type 0 \xe2\x86\x92 Type 0 \xe2\x86\x92 Type 0 \xe2\x86\x92 Type 0\n"
            "SemVerRefines old_req new_req old_ens new_ens =\n"
            "  (old_req \xe2\x86\x92 new_req) \xc3\x97 (old_req \xe2\x86\x92 new_ens \xe2\x86\x92 old_ens)\n\n",
            RATTLEGATE_VERSION, project_name ? project_name : "rattlegate_refinement");

    for (size_t i = 0; i < rep->ob_count; ++i) {
        const RgObligation *ob = &rep->obligations[i];
        fprintf(lf,
                "-- Function `%s` (%s:%d)\n"
                "pub refine_%s_pre : (%s) \xe2\x86\x92 (%s)\n"
                "refine_%s_pre h_old = ?prove_%s_pre\n\n"
                "pub refine_%s_post : (%s) \xe2\x86\x92 (%s) \xe2\x86\x92 (%s)\n"
                "refine_%s_post h_old h_new = ?prove_%s_post\n\n",
                ob->fn_name, ob->path, ob->line,
                ob->fn_name, ob->old_req, ob->new_req,
                ob->fn_name, ob->fn_name,
                ob->fn_name, ob->old_req, ob->new_ens, ob->old_ens,
                ob->fn_name, ob->fn_name);
    }
    bool lf_ok = !ferror(lf);
    if (fclose(lf) != 0) lf_ok = false;
    return lf_ok;
}
