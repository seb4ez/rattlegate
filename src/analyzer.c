#include "rattlegate.h"

#include <ctype.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

void rg_json_write_escaped(FILE *fp, const char *s) {
    fputc('"', fp);
    for (const unsigned char *p = (const unsigned char *)s; p && *p; ++p) {
        switch (*p) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp); break;
            case '\f': fputs("\\f", fp); break;
            case '\n': fputs("\\n", fp); break;
            case '\r': fputs("\\r", fp); break;
            case '\t': fputs("\\t", fp); break;
            default:
                if (*p < 0x20) fprintf(fp, "\\u%04x", (unsigned int)*p);
                else fputc((int)*p, fp);
        }
    }
    fputc('"', fp);
}

/* ── Safe string helpers ────────────────────────────────────────────────── */

static void copy_trunc(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, dst_sz, "%s", src);
}

static void copy_slice(char *dst, size_t dst_sz, const char *src, size_t len) {
    if (!dst || dst_sz == 0) return;
    size_t n = (len < dst_sz - 1) ? len : (dst_sz - 1);
    if (n > 0) memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool is_ident_start(unsigned char c) {
    return isalpha(c) || c == '_';
}

static bool is_ident_char(unsigned char c) {
    return isalnum(c) || c == '_';
}

static int line_of_offset(const char *s, size_t off) {
    int line = 1;
    for (size_t i = 0; i < off; ++i) {
        if (s[i] == '\n') line++;
    }
    return line;
}

static bool has_suffix(const char *s, const char *suf) {
    size_t sl = strlen(s), sufl = strlen(suf);
    return sl >= sufl && strcmp(s + sl - sufl, suf) == 0;
}

/* ── Finding list management ────────────────────────────────────────────── */

void rg_findings_init(RgFindingList *list) {
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
}

void rg_findings_free(RgFindingList *list) {
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->cap = 0;
}

void rg_findings_push(RgFindingList *list, const char *rule_id, const char *severity,
                      const char *path, int line, const char *symbol,
                      const char *message, const char *snippet) {
    if (list->count == list->cap) {
        size_t ncap = (list->cap == 0) ? 32 : list->cap * 2;
        RgFinding *nitems = realloc(list->items, ncap * sizeof(RgFinding));
        if (!nitems) return;
        list->items = nitems;
        list->cap = ncap;
    }
    RgFinding *f = &list->items[list->count++];
    memset(f, 0, sizeof(*f));
    copy_trunc(f->rule_id, sizeof(f->rule_id), rule_id);
    copy_trunc(f->severity, sizeof(f->severity), severity);
    copy_trunc(f->path, sizeof(f->path), path);
    f->line = line;
    copy_trunc(f->symbol, sizeof(f->symbol), symbol ? symbol : "");
    copy_trunc(f->message, sizeof(f->message), message);
    copy_trunc(f->snippet, sizeof(f->snippet), snippet ? snippet : "");
}

size_t rg_findings_error_count(const RgFindingList *list) {
    size_t n = 0;
    for (size_t i = 0; i < list->count; ++i) {
        if (strcmp(list->items[i].severity, "error") == 0) n++;
    }
    return n;
}

size_t rg_findings_warning_count(const RgFindingList *list) {
    size_t n = 0;
    for (size_t i = 0; i < list->count; ++i) {
        if (strcmp(list->items[i].severity, "warning") == 0) n++;
    }
    return n;
}

void rg_scan_report_init(RgScanReport *rep, const char *root) {
    memset(rep, 0, sizeof(*rep));
    copy_trunc(rep->root, sizeof(rep->root), root);
    rg_findings_init(&rep->findings);
}

void rg_scan_report_free(RgScanReport *rep) {
    rg_findings_free(&rep->findings);
    free(rep->hashes);
    rep->hashes = NULL;
    rep->hash_count = 0;
    rep->hash_cap = 0;
}

static void report_push_hash(RgScanReport *rep, const char *rel_path, const char hex[65]) {
    if (rep->hash_count == rep->hash_cap) {
        size_t ncap = (rep->hash_cap == 0) ? 32 : rep->hash_cap * 2;
        RgFileHash *nh = realloc(rep->hashes, ncap * sizeof(RgFileHash));
        if (!nh) return;
        rep->hashes = nh;
        rep->hash_cap = ncap;
    }
    RgFileHash *h = &rep->hashes[rep->hash_count++];
    copy_trunc(h->rel_path, sizeof(h->rel_path), rel_path);
    memcpy(h->sha256_hex, hex, 65);
}

/* ── Safe bounded file read ─────────────────────────────────────────────── */

char *rg_read_file_bounded(const char *path, size_t *out_len) {
    if (out_len) *out_len = 0;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return NULL;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > RG_MAX_FILE_BYTES) {
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    char *buf = malloc(sz + 1);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    size_t got = (sz > 0) ? fread(buf, 1, sz, fp) : 0;
    fclose(fp);
    /* Sanitize embedded NUL bytes to spaces so string ops remain safe */
    for (size_t i = 0; i < got; ++i) {
        if (buf[i] == '\0') buf[i] = ' ';
    }
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return buf;
}

/* ── Comment stripper preserving line numbers ───────────────────────────── */

char *rg_strip_rattle_comments(const char *src, size_t len) {
    char *out = malloc(len + 1);
    if (!out) return NULL;
    size_t i = 0;
    bool in_str = false;
    bool in_char = false;
    while (i < len) {
        char c = src[i];
        char nxt = (i + 1 < len) ? src[i + 1] : '\0';
        if (in_str) {
            out[i] = c;
            if (c == '\\' && i + 1 < len) {
                out[i + 1] = src[i + 1];
                i += 2;
                continue;
            }
            if (c == '"') in_str = false;
            i++;
            continue;
        }
        if (in_char) {
            out[i] = c;
            if (c == '\\' && i + 1 < len) {
                out[i + 1] = src[i + 1];
                i += 2;
                continue;
            }
            if (c == '\'') in_char = false;
            i++;
            continue;
        }
        if (c == '"') {
            in_str = true;
            out[i++] = c;
            continue;
        }
        if (c == '\'' && nxt && nxt != '\'') {
            if ((i + 2 < len && src[i + 2] == '\'') ||
                (nxt == '\\' && i + 3 < len && src[i + 3] == '\'')) {
                in_char = true;
                out[i++] = c;
                continue;
            }
        }
        if (c == '/' && nxt == '/') {
            while (i < len && src[i] != '\n') {
                out[i++] = ' ';
            }
            continue;
        }
        if (c == '/' && nxt == '*') {
            int depth = 1;
            out[i++] = ' ';
            out[i++] = ' ';
            while (i < len && depth > 0) {
                if (src[i] == '/' && i + 1 < len && src[i + 1] == '*') {
                    depth++;
                    out[i++] = ' ';
                    out[i++] = ' ';
                } else if (src[i] == '*' && i + 1 < len && src[i + 1] == '/') {
                    depth--;
                    out[i++] = ' ';
                    out[i++] = ' ';
                } else if (src[i] == '\n') {
                    out[i++] = '\n';
                } else {
                    out[i++] = ' ';
                }
            }
            continue;
        }
        out[i++] = c;
    }
    out[len] = '\0';
    return out;
}

static bool find_balanced(const char *s, size_t len, size_t open_pos,
                          char open_ch, char close_ch,
                          size_t *out_inner_start, size_t *out_inner_len, size_t *out_end) {
    if (open_pos >= len || s[open_pos] != open_ch) return false;
    int depth = 0;
    bool in_str = false;
    for (size_t i = open_pos; i < len; ++i) {
        char c = s[i];
        if (in_str) {
            if (c == '\\' && i + 1 < len) { i++; continue; }
            if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == open_ch) {
            depth++;
        } else if (c == close_ch) {
            depth--;
            if (depth == 0) {
                *out_inner_start = open_pos + 1;
                *out_inner_len = i - (open_pos + 1);
                *out_end = i + 1;
                return true;
            }
        }
    }
    return false;
}

static bool match_word_at(const char *s, size_t len, size_t pos, const char *word) {
    size_t wl = strlen(word);
    if (pos + wl > len) return false;
    if (pos > 0 && is_ident_char((unsigned char)s[pos - 1])) return false;
    if (memcmp(s + pos, word, wl) != 0) return false;
    if (pos + wl < len && is_ident_char((unsigned char)s[pos + wl])) return false;
    return true;
}

/* ── Clause checks (RT001–RT013) ────────────────────────────────────────── */

static void trim_bounds(const char *s, size_t len, const char **out_p, size_t *out_len) {
    size_t a = 0, b = len;
    while (a < b && isspace((unsigned char)s[a])) a++;
    while (b > a && isspace((unsigned char)s[b - 1])) b--;
    *out_p = s + a;
    *out_len = b - a;
}

static bool str_eq_slice(const char *p, size_t len, const char *lit) {
    size_t ll = strlen(lit);
    return len == ll && memcmp(p, lit, ll) == 0;
}

static bool is_opaque_type_in_params(const char *params, const char *pname) {
    /* Look for `pname : ... Cell|RefCell|Mutex|RwLock|OnceCell|OnceLock|LazyCell|LazyLock|TakeOnce|Weak|Atomic*` */
    static const char *OPAQUE[] = {
        "Cell", "RefCell", "OnceCell", "Mutex", "RwLock",
        "OnceLock", "LazyCell", "LazyLock", "TakeOnce", "Weak", "Atomic"
    };
    const char *p = params;
    size_t pl = strlen(pname);
    while ((p = strstr(p, pname)) != NULL) {
        bool left_ok = (p == params || !is_ident_char((unsigned char)p[-1]));
        bool right_ok = (!is_ident_char((unsigned char)p[pl]));
        if (left_ok && right_ok) {
            const char *colon = strchr(p + pl, ':');
            const char *seg_end = p + pl;
            int depth = 0;
            while (*seg_end) {
                if (*seg_end == '<' || *seg_end == '(' || *seg_end == '[') depth++;
                else if (*seg_end == '>' || *seg_end == ')' || *seg_end == ']') { if (depth > 0) depth--; }
                else if (*seg_end == ',' && depth == 0) break;
                seg_end++;
            }
            if (colon && colon < seg_end) {
                size_t seg_len = (size_t)(seg_end - colon);
                for (size_t k = 0; k < sizeof(OPAQUE) / sizeof(OPAQUE[0]); ++k) {
                    const char *hit = colon;
                    size_t olen = strlen(OPAQUE[k]);
                    bool prefix_match = (strcmp(OPAQUE[k], "Atomic") == 0);
                    while ((hit = strstr(hit, OPAQUE[k])) != NULL && (size_t)(hit - colon) < seg_len) {
                        bool hl = !is_ident_char((unsigned char)hit[-1]);
                        bool hr = prefix_match ? true : !is_ident_char((unsigned char)hit[olen]);
                        if (hl && hr) return true;
                        hit += olen;
                    }
                }
            }
        }
        p += pl;
    }
    return false;
}

static void check_clause(const char *kind, const char *raw_body, size_t raw_len, int line,
                         const char *fn_name, const char *params, bool is_unsafe,
                         const char *path, RgFindingList *out) {
    const char *body = NULL;
    size_t blen = 0;
    trim_bounds(raw_body, raw_len, &body, &blen);

    char *bstr = malloc(blen + 1);
    if (!bstr) return;
    memcpy(bstr, body, blen);
    bstr[blen] = '\0';

    /* RT007: Empty / tautological ensures / vacuous requires */
    if (blen == 0) {
        char msg[256];
        snprintf(msg, sizeof(msg), "Empty `%s` clause on `%s`.", kind, fn_name);
        rg_findings_push(out, "RT007", "error", path, line, fn_name, msg, kind);
        free(bstr);
        return;
    }
    if (strcmp(kind, "ensures") == 0) {
        if (str_eq_slice(body, blen, "\xe2\x8a\xa4") || /* ⊤ */
            str_eq_slice(body, blen, "Unit") ||
            str_eq_slice(body, blen, "Unit {0}") ||
            str_eq_slice(body, blen, "true") ||
            str_eq_slice(body, blen, "True")) {
            char msg[256];
            snprintf(msg, sizeof(msg), "Tautological `ensures` clause `%s` proves nothing about `%s`.", bstr, fn_name);
            rg_findings_push(out, "RT007", "error", path, line, fn_name, msg, bstr);
        }
    } else if (strcmp(kind, "requires") == 0) {
        if (str_eq_slice(body, blen, "\xe2\x8a\xa5") || /* ⊥ */
            str_eq_slice(body, blen, "false") ||
            str_eq_slice(body, blen, "False")) {
            bool is_unreach = is_unsafe && strncmp(fn_name, "unreachable", 11) == 0;
            if (!is_unreach) {
                char msg[256];
                snprintf(msg, sizeof(msg), "Contradictory `requires` clause `%s` makes `%s` vacuously verified.", bstr, fn_name);
                rg_findings_push(out, "RT007", "error", path, line, fn_name, msg, bstr);
            }
        }
    }

    /* Scan clause tokens for RT001, RT002, RT003, RT004 */
    for (size_t i = 0; i < blen; ++i) {
        /* RT001 / RT002 / RT003: Some/Ok/Err followed by pattern trap */
        const char *ctor = NULL;
        if (match_word_at(bstr, blen, i, "Some")) ctor = "Some";
        else if (match_word_at(bstr, blen, i, "Ok")) ctor = "Ok";
        else if (match_word_at(bstr, blen, i, "Err")) ctor = "Err";
        if (ctor) {
            size_t j = i + strlen(ctor);
            if (j < blen && isspace((unsigned char)bstr[j])) {
                while (j < blen && isspace((unsigned char)bstr[j])) j++;
                if (j < blen && strncmp(bstr + j, "types.", 6) != 0) {
                    /* RT002: typed literal (1u8), negative literal (-1), char literal ('a' or '\n') */
                    bool is_char_lit = (bstr[j] == '\'' &&
                        ((j + 2 < blen && bstr[j + 2] == '\'') ||
                         (j + 3 < blen && bstr[j + 1] == '\\' && bstr[j + 3] == '\'')));
                    if ((bstr[j] == '-' && j + 1 < blen && isdigit((unsigned char)bstr[j + 1])) || is_char_lit) {
                        rg_findings_push(out, "RT002", "error", path, line, fn_name,
                                         "Signed or quoted literal in pattern silently binds a wildcard.", ctor);
                    } else if (isdigit((unsigned char)bstr[j])) {
                        size_t k = j;
                        while (k < blen && isdigit((unsigned char)bstr[k])) k++;
                        if (k < blen && (bstr[k] == 'u' || bstr[k] == 'i' || bstr[k] == 'f')) {
                            rg_findings_push(out, "RT002", "error", path, line, fn_name,
                                             "Typed integer/float literal in pattern silently binds a wildcard.", ctor);
                        }
                    } else if (isupper((unsigned char)bstr[j])) {
                        size_t k = j;
                        bool all_upper = true;
                        while (k < blen && is_ident_char((unsigned char)bstr[k])) {
                            if (islower((unsigned char)bstr[k])) all_upper = false;
                            k++;
                        }
                        size_t idlen = k - j;
                        if (k + 1 < blen && bstr[k] == ':' && bstr[k + 1] == ':') {
                            rg_findings_push(out, "RT003", "error", path, line, fn_name,
                                             "Qualified variant pattern in Option/Result binds a variable if wrapped/referenced.", ctor);
                        } else if (idlen >= 2 && (all_upper || str_eq_slice(bstr + j, idlen, "Null"))) {
                            char idbuf[64];
                            copy_slice(idbuf, sizeof(idbuf), bstr + j, idlen);
                            char msg[256];
                            snprintf(msg, sizeof(msg), "Pattern `%s %s` binds fresh wildcard `%s`; use `≡ %s types.%s`.",
                                     ctor, idbuf, idbuf, ctor, idbuf);
                            rg_findings_push(out, "RT001", "error", path, line, fn_name, msg, idbuf);
                        }
                    }
                }
            }
        }

        /* RT003: `let` pattern traps (`let (Hue::Warm, n) =` or `let Warm = result`) */
        if (match_word_at(bstr, blen, i, "let")) {
            size_t j = i + 3;
            while (j < blen && isspace((unsigned char)bstr[j])) j++;
            if (j < blen && bstr[j] == '(') {
                size_t close = j;
                while (close < blen && bstr[close] != ')' && bstr[close] != '=') close++;
                if (close < blen && bstr[close] == ')') {
                    char tup[128];
                    copy_slice(tup, sizeof(tup), bstr + j, close - j + 1);
                    if (strstr(tup, "::") != NULL) {
                        rg_findings_push(out, "RT003", "error", path, line, fn_name,
                                         "Contract `let` tuple pattern with `::` does not test the variant.", tup);
                    }
                }
            } else if (j < blen && isupper((unsigned char)bstr[j])) {
                size_t k = j;
                while (k < blen && (is_ident_char((unsigned char)bstr[k]) || bstr[k] == ':')) k++;
                size_t eq = k;
                while (eq < blen && isspace((unsigned char)bstr[eq])) eq++;
                if (eq < blen && bstr[eq] == '=' && (eq + 1 >= blen || bstr[eq + 1] != '=')) {
                    size_t rhs = eq + 1;
                    while (rhs < blen && isspace((unsigned char)bstr[rhs])) rhs++;
                    /* Exempt AnTT predicate definitions `let AreInOrder = λ ...` */
                    bool is_lambda = (rhs + 1 < blen && (unsigned char)bstr[rhs] == 0xce && (unsigned char)bstr[rhs + 1] == 0xbb);
                    bool is_forall = (rhs + 2 < blen && (unsigned char)bstr[rhs] == 0xe2 && (unsigned char)bstr[rhs + 1] == 0x88 && (unsigned char)bstr[rhs + 2] == 0x80);
                    bool is_paren_typed = (rhs < blen && bstr[rhs] == '(');
                    size_t rhs_end = rhs;
                    while (rhs_end < blen && (is_ident_char((unsigned char)bstr[rhs_end]) || bstr[rhs_end] == '.')) rhs_end++;
                    while (rhs_end < blen && isspace((unsigned char)bstr[rhs_end])) rhs_end++;
                    bool is_single_val = (rhs_end >= blen || bstr[rhs_end] == ';' || bstr[rhs_end] == '\n');
                    if (!is_lambda && !is_forall && !is_paren_typed && is_single_val && rhs < blen && is_ident_start((unsigned char)bstr[rhs])) {
                        char pat[64];
                        copy_slice(pat, sizeof(pat), bstr + j, k - j);
                        char msg[256];
                        snprintf(msg, sizeof(msg), "Contract `let %s = ...` binds a variable instead of testing variant `%s`.", pat, pat);
                        rg_findings_push(out, "RT003", "error", path, line, fn_name, msg, pat);
                    }
                }
            }
        }

        /* RT004: Unspaced operators like `n+1`, `a*b`, `x∷[]` (exempt `field-0`, `loop-i`, `T-Trait`) */
        if (i > 0 && i + 1 < blen &&
            (bstr[i] == '+' || bstr[i] == '*' || bstr[i] == '/' || bstr[i] == '<' || bstr[i] == '>')) {
            bool left_id = isalnum((unsigned char)bstr[i - 1]) || bstr[i - 1] == '_';
            bool right_id = isalnum((unsigned char)bstr[i + 1]) || bstr[i + 1] == '_';
            if (left_id && right_id) {
                char snip[32];
                size_t s0 = (i >= 3) ? i - 3 : 0;
                size_t s1 = (i + 4 <= blen) ? i + 4 : blen;
                copy_slice(snip, sizeof(snip), bstr + s0, s1 - s0);
                rg_findings_push(out, "RT004", "error", path, line, fn_name,
                                 "Unspaced operator in AnTT contract tokenizes as a single variable name.", snip);
            }
        }
        /* Unicode ∷ (E2 88 B7) unspaced */
        if (i > 0 && i + 3 < blen &&
            (unsigned char)bstr[i] == 0xe2 && (unsigned char)bstr[i + 1] == 0x88 && (unsigned char)bstr[i + 2] == 0xb7) {
            if (!isspace((unsigned char)bstr[i - 1]) && !isspace((unsigned char)bstr[i + 3])) {
                rg_findings_push(out, "RT004", "error", path, line, fn_name,
                                 "Unspaced `∷` operator in AnTT contract tokenizes as a single variable name.", "x∷[]");
            }
        }
    }

    /* RT005: ASCII ==/!=, `/ 0`, inline `--` */
    if (strstr(bstr, "==") != NULL || strstr(bstr, "!=") != NULL) {
        rg_findings_push(out, "RT005", "warning", path, line, fn_name,
                         "ASCII `==`/`!=` inside AnTT contract; use Unicode `≡`/`≢`.", "==");
    }
    if (strstr(bstr, "/ 0") != NULL) {
        rg_findings_push(out, "RT005", "warning", path, line, fn_name,
                         "Division by literal 0 evaluates to 0 in AnTT contracts.", "/ 0");
    }
    if (strstr(bstr, "--") != NULL) {
        rg_findings_push(out, "RT005", "warning", path, line, fn_name,
                         "`--` inside contract braces starts an AnTT comment.", "--");
    }

    /* RT006: `.now` used on `&mut` param in `ensures` */
    if (strcmp(kind, "ensures") == 0 && strstr(params, "&mut") != NULL && strstr(bstr, ".now") != NULL) {
        /* Parse param names whose type starts with &mut */
        const char *p = params;
        while (*p) {
            while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
            if (!*p) break;
            const char *seg_end = p;
            int depth = 0;
            while (*seg_end) {
                if (*seg_end == '<' || *seg_end == '(' || *seg_end == '[') depth++;
                else if (*seg_end == '>' || *seg_end == ')' || *seg_end == ']') { if (depth > 0) depth--; }
                else if (*seg_end == ',' && depth == 0) break;
                seg_end++;
            }
            char seg[256];
            copy_slice(seg, sizeof(seg), p, (size_t)(seg_end - p));
            if (strstr(seg, "&mut") != NULL) {
                char pname[64] = {0};
                bool has_self_word = false;
                size_t slen = strlen(seg);
                for (size_t si = 0; si < slen; ++si) {
                    if (match_word_at(seg, slen, si, "self")) { has_self_word = true; break; }
                }
                if (has_self_word) {
                    copy_trunc(pname, sizeof(pname), "self");
                } else {
                    const char *col = strchr(seg, ':');
                    if (col) {
                        const char *ns = seg;
                        if (strncmp(ns, "mut ", 4) == 0) ns += 4;
                        while (*ns && isspace((unsigned char)*ns)) ns++;
                        size_t nlen = 0;
                        while (ns + nlen < col && is_ident_char((unsigned char)ns[nlen])) nlen++;
                        copy_slice(pname, sizeof(pname), ns, nlen);
                    }
                }
                if (pname[0]) {
                    char needle[80];
                    snprintf(needle, sizeof(needle), "%s.now", pname);
                    const char *hit = bstr;
                    bool matched_now = false;
                    while ((hit = strstr(hit, needle)) != NULL) {
                        if (hit == bstr || !is_ident_char((unsigned char)hit[-1])) {
                            matched_now = true;
                            break;
                        }
                        hit += strlen(needle);
                    }
                    if (matched_now) {
                        char msg[256];
                        snprintf(msg, sizeof(msg), "Mutable parameter `%s` uses `.now` in `ensures`; use `.old`/`.new`.", pname);
                        rg_findings_push(out, "RT006", "error", path, line, fn_name, msg, needle);
                    }
                }
            }
            p = seg_end;
        }
    }

    /* RT010: `.new` in `requires` */
    const char *dn = strstr(bstr, ".new");
    if (strcmp(kind, "requires") == 0 && dn != NULL && !is_ident_char((unsigned char)dn[4])) {
        rg_findings_push(out, "RT010", "error", path, line, fn_name,
                         "Reference `.new` in `requires` can make a contract vacuous/empty; use `.old`.", ".new");
    }

    /* RT011: Existential `(x : types.Struct) ×` */
    const char *tpos = strstr(bstr, ": types.");
    if (tpos && strstr(tpos, "\xc3\x97") != NULL) { /* × in UTF-8 is C3 97 */
        const char *after = tpos + 8;
        if (isupper((unsigned char)*after)) {
            rg_findings_push(out, "RT011", "warning", path, line, fn_name,
                             "Existential over `types.<Struct>` ignores its invariant; conjoin it explicitly.", ": types.");
        }
    }

    /* RT012: `requires run ensures` */
    if (strstr(bstr, "requires run ensures") != NULL) {
        rg_findings_push(out, "RT012", "error", path, line, fn_name,
                         "`requires run ensures` overrides crate `#![total]`/`#![never_panics]` without `#[partial]`.",
                         "requires run ensures");
    }

    /* RT013: `≡` on opaque Cell/Mutex/Atomic parameter */
    if (strstr(bstr, "\xe2\x89\xa1") != NULL) { /* ≡ in UTF-8 is E2 89 A1 */
        const char *p = params;
        while (*p) {
            while (*p && (isspace((unsigned char)*p) || *p == ',')) p++;
            if (!*p) break;
            const char *seg_end = p;
            int depth = 0;
            while (*seg_end) {
                if (*seg_end == '<' || *seg_end == '(' || *seg_end == '[') depth++;
                else if (*seg_end == '>' || *seg_end == ')' || *seg_end == ']') { if (depth > 0) depth--; }
                else if (*seg_end == ',' && depth == 0) break;
                seg_end++;
            }
            const char *col = strchr(p, ':');
            if (col && col < seg_end) {
                const char *ns = p;
                if (strncmp(ns, "mut ", 4) == 0) ns += 4;
                size_t nlen = 0;
                while (ns + nlen < col && is_ident_char((unsigned char)ns[nlen])) nlen++;
                char pname[64];
                copy_slice(pname, sizeof(pname), ns, nlen);
                if (pname[0] && is_opaque_type_in_params(params, pname)) {
                    char eq1[80], eq2[80];
                    snprintf(eq1, sizeof(eq1), "%s \xe2\x89\xa1", pname);
                    snprintf(eq2, sizeof(eq2), "\xe2\x89\xa1 %s", pname);
                    if (strstr(bstr, eq1) || strstr(bstr, eq2)) {
                        char msg[256];
                        snprintf(msg, sizeof(msg), "Clause compares opaque Cell/Mutex/Atomic param `%s` with `≡`.", pname);
                        rg_findings_push(out, "RT013", "error", path, line, fn_name, msg, pname);
                    }
                }
            }
            p = seg_end;
        }
    }

    free(bstr);
}

/* ── Main .rt file analyzer ─────────────────────────────────────────────── */

void rg_analyze_rattle_source(const char *src, size_t len, const char *path, RgFindingList *out) {
    char *cleaned = rg_strip_rattle_comments(src, len);
    if (!cleaned) return;

    /* Scan crate attrs, #[tactic], unsafe {, extern "..." */
    for (size_t i = 0; i < len; ++i) {
        if (cleaned[i] == '#' && i + 2 < len && cleaned[i + 1] == '!' && cleaned[i + 2] == '[') {
            size_t end = i + 3;
            while (end < len && cleaned[end] != ']') end++;
            char attr[128];
            copy_slice(attr, sizeof(attr), cleaned + i + 3, end - (i + 3));
            if (strncmp(attr, "dialect(Rust)", 13) == 0) {
                rg_findings_push(out, "BG004", "warning", path, line_of_offset(cleaned, i), "",
                                 "`#![dialect(Rust)]` disables Rattle contract checking (memory-safety only).",
                                 "#![dialect(Rust)]");
            }
        }
        if (cleaned[i] == '#' && i + 1 < len && cleaned[i + 1] == '[') {
            size_t end = i + 2;
            while (end < len && cleaned[end] != ']') end++;
            char attr[128];
            copy_slice(attr, sizeof(attr), cleaned + i + 2, end - (i + 2));
            if (strcmp(attr, "tactic") == 0 || strncmp(attr, "tactic(", 7) == 0) {
                rg_findings_push(out, "RT009", "error", path, line_of_offset(cleaned, i), "",
                                 "`#[tactic]` is a hard error in `.rt` source; configure `default_tactic` in `proofs/Lib.antt`.",
                                 "#[tactic]");
            }
        }
        if (match_word_at(cleaned, len, i, "unsafe")) {
            size_t j = i + 6;
            while (j < len && isspace((unsigned char)cleaned[j])) j++;
            if (j < len && cleaned[j] == '{') {
                rg_findings_push(out, "BG004", "warning", path, line_of_offset(cleaned, i), "",
                                 "`unsafe` block requires manual separation-logic verification.", "unsafe { ... }");
            }
        }
        if (match_word_at(cleaned, len, i, "extern")) {
            size_t j = i + 6;
            while (j < len && isspace((unsigned char)cleaned[j])) j++;
            if (j < len && cleaned[j] == '"') {
                rg_findings_push(out, "BG004", "warning", path, line_of_offset(cleaned, i), "",
                                 "`extern` introduces unverified FFI axioms and restricts verification to MIR.",
                                 "extern \"C\"");
            }
        }
    }

    /* Scan functions */
    for (size_t i = 0; i < len; ++i) {
        if (!match_word_at(cleaned, len, i, "fn")) continue;
        size_t j = i + 2;
        while (j < len && isspace((unsigned char)cleaned[j])) j++;
        if (j >= len || !is_ident_start((unsigned char)cleaned[j])) continue;
        size_t name_start = j;
        while (j < len && is_ident_char((unsigned char)cleaned[j])) j++;
        char fn_name[128];
        copy_slice(fn_name, sizeof(fn_name), cleaned + name_start, j - name_start);
        int fn_line = line_of_offset(cleaned, name_start);

        /* Skip optional generics `<...>` */
        while (j < len && isspace((unsigned char)cleaned[j])) j++;
        if (j < len && cleaned[j] == '<') {
            int gdepth = 0;
            while (j < len) {
                if (cleaned[j] == '<') gdepth++;
                else if (cleaned[j] == '>') { gdepth--; if (gdepth == 0) { j++; break; } }
                j++;
            }
        }
        while (j < len && isspace((unsigned char)cleaned[j])) j++;
        if (j >= len || cleaned[j] != '(') continue;

        /* Look backward up to 256 bytes for attributes (`#[unconfined]`, `#[partial]`, `unsafe`) */
        size_t back_start = (i > 256) ? i - 256 : 0;
        /* Stop at previous `;` or `}` */
        for (size_t b = i; b > back_start; --b) {
            if (cleaned[b - 1] == ';' || cleaned[b - 1] == '}' || cleaned[b - 1] == '{') {
                back_start = b;
                break;
            }
        }
        char header_prefix[260];
        copy_slice(header_prefix, sizeof(header_prefix), cleaned + back_start, i - back_start);
        bool is_unsafe = strstr(header_prefix, "unsafe") != NULL;
        if (strstr(header_prefix, "#[unconfined]") != NULL) {
            char msg[256];
            snprintf(msg, sizeof(msg), "Function `%s` opts out of strict purity/totality with `#[unconfined]`.", fn_name);
            rg_findings_push(out, "BG004", "warning", path, fn_line, fn_name, msg, "#[unconfined]");
        }
        if (strstr(header_prefix, "#[partial]") != NULL) {
            char msg[256];
            snprintf(msg, sizeof(msg), "Function `%s` opts out of strict purity/totality with `#[partial]`.", fn_name);
            rg_findings_push(out, "BG004", "warning", path, fn_line, fn_name, msg, "#[partial]");
        }

        size_t p_start = 0, p_len = 0, pos = 0;
        if (!find_balanced(cleaned, len, j, '(', ')', &p_start, &p_len, &pos)) continue;
        char params[512];
        copy_slice(params, sizeof(params), cleaned + p_start, p_len);

        /* Advance past optional return type and `where` until `requires`, `ensures`, `{`, or `;` */
        int depth = 0;
        while (pos < len) {
            char c = cleaned[pos];
            if (c == '(' || c == '<' || c == '[') depth++;
            else if (c == ')' || c == '>' || c == ']') { if (depth > 0) depth--; }
            if (depth == 0) {
                if (c == '{' || c == ';') break;
                if (match_word_at(cleaned, len, pos, "requires") ||
                    match_word_at(cleaned, len, pos, "ensures") ||
                    match_word_at(cleaned, len, pos, "always")) {
                    break;
                }
            }
            pos++;
        }

        /* Parse zero or more `requires`/`ensures`/`always io` clauses */
        while (pos < len) {
            while (pos < len && isspace((unsigned char)cleaned[pos])) pos++;
            const char *ckind = NULL;
            if (match_word_at(cleaned, len, pos, "requires")) { ckind = "requires"; pos += 8; }
            else if (match_word_at(cleaned, len, pos, "ensures")) { ckind = "ensures"; pos += 7; }
            else if (match_word_at(cleaned, len, pos, "always")) {
                pos += 6;
                while (pos < len && cleaned[pos] != '{' && cleaned[pos] != ';') pos++;
                size_t a_s, a_l, a_e;
                if (find_balanced(cleaned, len, pos, '{', '}', &a_s, &a_l, &a_e)) { pos = a_e; continue; }
                break;
            } else {
                break;
            }
            int cline = line_of_offset(cleaned, pos);
            while (pos < len && isspace((unsigned char)cleaned[pos])) pos++;
            /* Optional clause name */
            if (pos < len && is_ident_start((unsigned char)cleaned[pos])) {
                while (pos < len && is_ident_char((unsigned char)cleaned[pos])) pos++;
                while (pos < len && isspace((unsigned char)cleaned[pos])) pos++;
            }
            size_t c_start = 0, c_len = 0, c_end = 0;
            if (!find_balanced(cleaned, len, pos, '{', '}', &c_start, &c_len, &c_end)) break;
            check_clause(ckind, cleaned + c_start, c_len, cline, fn_name, params, is_unsafe, path, out);
            pos = c_end;
        }

        /* Inspect function body for RT008 (OOM vacuity) */
        while (pos < len && isspace((unsigned char)cleaned[pos])) pos++;
        if (pos < len && cleaned[pos] == '{') {
            int bline = line_of_offset(cleaned, pos);
            size_t b_start = 0, b_len = 0, b_end = 0;
            if (find_balanced(cleaned, len, pos, '{', '}', &b_start, &b_len, &b_end)) {
                char *body_copy = malloc(b_len + 1);
                if (body_copy) {
                    memcpy(body_copy, cleaned + b_start, b_len);
                    body_copy[b_len] = '\0';
                    if (strstr(body_copy, "out_of_memory(") != NULL ||
                        (strstr(body_copy, "from_elem(") != NULL && strstr(body_copy, "!0") != NULL) ||
                        strstr(body_copy, "Vec::with_capacity(usize::MAX") != NULL) {
                        char msg[256];
                        snprintf(msg, sizeof(msg),
                                 "Unbounded allocation or `out_of_memory()` in `%s` can vacuously satisfy `ensures`.",
                                 fn_name);
                        rg_findings_push(out, "RT008", "warning", path, bline, fn_name, msg, fn_name);
                    }
                    free(body_copy);
                }
            }
        }
    }

    free(cleaned);
}

/* ── .antt analyzer (BG005) ─────────────────────────────────────────────── */

void rg_analyze_antt_source(const char *src, size_t len, const char *path, RgFindingList *out) {
    int line = 1;
    size_t i = 0;
    while (i < len) {
        size_t line_start = i;
        while (i < len && src[i] != '\n') i++;
        size_t line_len = i - line_start;
        if (i < len && src[i] == '\n') i++;

        /* Stop at `--` comment */
        size_t code_len = line_len;
        for (size_t k = 0; k + 1 < line_len; ++k) {
            if (src[line_start + k] == '-' && src[line_start + k + 1] == '-') {
                code_len = k;
                break;
            }
        }

        /* Scan for ?hole and {! probe !} */
        for (size_t k = 0; k < code_len; ++k) {
            char c = src[line_start + k];
            if (c == '?' && (k == 0 || !is_ident_char((unsigned char)src[line_start + k - 1])) &&
                k + 1 < code_len && is_ident_start((unsigned char)src[line_start + k + 1])) {
                size_t e = k + 1;
                while (e < code_len && (is_ident_char((unsigned char)src[line_start + e]) || src[line_start + e] == '-')) e++;
                char hname[64];
                copy_slice(hname, sizeof(hname), src + line_start + k, e - k);
                char msg[256];
                snprintf(msg, sizeof(msg), "Unproved typed hole `%s` left in AnTT file.", hname);
                rg_findings_push(out, "BG005", "error", path, line, hname, msg, hname);
            }
            if (c == '{' && k + 1 < code_len && src[line_start + k + 1] == '!') {
                rg_findings_push(out, "BG005", "error", path, line, "",
                                 "Debug probe `{! ... !}` left in AnTT file.", "{! ... !}");
            }
        }
        line++;
    }
}

/* ── BUILD.bazel analyzer (BG001, BG002, BG003, BG007) ─────────────────── */

void rg_analyze_bazel_source(const char *src, size_t len, const char *path, RgFindingList *out) {
    /* Strip # comments preserving newlines */
    char *cleaned = malloc(len + 1);
    if (!cleaned) return;
    bool in_str = false;
    for (size_t i = 0; i < len; ++i) {
        char c = src[i];
        if (in_str) {
            cleaned[i] = c;
            if (c == '\\' && i + 1 < len) {
                cleaned[i + 1] = src[i + 1];
                i++;
                continue;
            }
            if (c == '"') in_str = false;
        } else if (c == '"') {
            in_str = true;
            cleaned[i] = c;
        } else if (c == '#') {
            while (i < len && src[i] != '\n') cleaned[i++] = ' ';
            if (i < len) cleaned[i] = '\n';
        } else {
            cleaned[i] = c;
        }
    }
    cleaned[len] = '\0';

    for (size_t i = 0; i < len; ++i) {
        if (strncmp(cleaned + i, "rattle_", 7) != 0) continue;
        if (i > 0 && is_ident_char((unsigned char)cleaned[i - 1])) continue;
        size_t j = i;
        while (j < len && is_ident_char((unsigned char)cleaned[j])) j++;
        char rule[64];
        copy_slice(rule, sizeof(rule), cleaned + i, j - i);
        size_t k = j;
        while (k < len && isspace((unsigned char)cleaned[k])) k++;
        if (k >= len || cleaned[k] != '(') continue;

        int tline = line_of_offset(cleaned, i);
        size_t a_s = 0, a_l = 0, a_e = 0;
        if (!find_balanced(cleaned, len, k, '(', ')', &a_s, &a_l, &a_e)) continue;

        char *args = malloc(a_l + 1);
        if (!args) continue;
        memcpy(args, cleaned + a_s, a_l);
        args[a_l] = '\0';

        /* Extract name = "..." */
        char tname[128] = "<unnamed>";
        const char *np = strstr(args, "name");
        if (np) {
            const char *q1 = strchr(np, '"');
            if (q1) {
                const char *q2 = strchr(q1 + 1, '"');
                if (q2) copy_slice(tname, sizeof(tname), q1 + 1, (size_t)(q2 - (q1 + 1)));
            }
        }

        if (strcmp(rule, "rattle_join") == 0) {
            char msg[256];
            snprintf(msg, sizeof(msg), "Target `%s` uses `rattle_join`, which always builds unproved.", tname);
            rg_findings_push(out, "BG007", "error", path, tline, tname, msg, "rattle_join");
        }
        const char *pp = strstr(args, "proved");
        bool proved_false = false;
        while (pp) {
            if ((pp == args || !is_ident_char((unsigned char)pp[-1])) && !is_ident_char((unsigned char)pp[6])) {
                const char *eq = pp + 6;
                while (*eq && isspace((unsigned char)*eq)) eq++;
                if (*eq == '=') {
                    eq++;
                    while (*eq && isspace((unsigned char)*eq)) eq++;
                    if (strncmp(eq, "False", 5) == 0 && !is_ident_char((unsigned char)eq[5])) { proved_false = true; break; }
                }
            }
            pp = strstr(pp + 6, "proved");
        }
        if (proved_false) {
            char msg[256];
            snprintf(msg, sizeof(msg), "Target `%s` sets `proved = False`, disabling all verification.", tname);
            rg_findings_push(out, "BG001", "error", path, tline, tname, msg, "proved = False");
        }
        /* Check non-empty list attributes: unproved = [...], unproved_tests = [...], axioms = [...] */
        const char *list_attrs[3][3] = {
            {"unproved", "BG002", "error"},
            {"unproved_tests", "BG002", "error"},
            {"axioms", "BG003", "warning"}
        };
        for (int a = 0; a < 3; ++a) {
            const char *ap = args;
            size_t alen = strlen(list_attrs[a][0]);
            while ((ap = strstr(ap, list_attrs[a][0])) != NULL) {
                bool lok = (ap == args || !is_ident_char((unsigned char)ap[-1]));
                bool rok = !is_ident_char((unsigned char)ap[alen]);
                if (lok && rok) {
                    const char *eq = ap + alen;
                    while (*eq && isspace((unsigned char)*eq)) eq++;
                    if (*eq == '=') {
                        eq++; while (*eq && isspace((unsigned char)*eq)) eq++; const char *lb = (*eq == '[') ? eq : NULL;
                        const char *rb = lb ? strchr(lb, ']') : NULL;
                        if (lb && rb) {
                            bool has_item = false;
                            for (const char *c = lb + 1; c < rb; ++c) {
                                if (*c == '"' || *c == '\'') { has_item = true; break; }
                            }
                            if (has_item) {
                                char msg[256];
                                snprintf(msg, sizeof(msg), "Target `%s` sets non-empty `%s = [...]`.", tname, list_attrs[a][0]);
                                rg_findings_push(out, list_attrs[a][1], list_attrs[a][2], path, tline, tname, msg, list_attrs[a][0]);
                            }
                        }
                    }
                }
                ap += alen;
            }
        }
        free(args);
        i = a_e - 1;
    }

    free(cleaned);
}

/* ── Directory walker (bounded depth, skips broken symlinks, detects .cache) */

static void scan_single_file(const char *full_path, const char *rel_path, RgScanReport *rep) {
    if (has_suffix(rel_path, ".axioms")) {
        char msg[256];
        snprintf(msg, sizeof(msg), "Committed `.axioms` artifact `%.120s` may be stale; trust only live verdict output.", rel_path);
        rg_findings_push(&rep->findings, "BG006", "error", rel_path, 1, rel_path, msg, ".axioms");
        return;
    }

    const char *base = strrchr(rel_path, '/');
    base = base ? base + 1 : rel_path;
    bool is_rt = has_suffix(base, ".rt");
    bool is_antt = has_suffix(base, ".antt");
    bool is_bazel = (strcmp(base, "BUILD") == 0 || strcmp(base, "BUILD.bazel") == 0);
    if (!is_rt && !is_antt && !is_bazel) return;

    size_t flen = 0;
    char *content = rg_read_file_bounded(full_path, &flen);
    if (!content) return; /* Skips broken symlinks, directories, or >16MiB files safely */

    char hex[65];
    rg_sha256_hex((const uint8_t *)content, flen, hex);
    report_push_hash(rep, rel_path, hex);
    rep->files_scanned++;

    if (is_rt) {
        rep->rt_files++;
        rg_analyze_rattle_source(content, flen, rel_path, &rep->findings);
    } else if (is_antt) {
        rep->antt_files++;
        rg_analyze_antt_source(content, flen, rel_path, &rep->findings);
    } else if (is_bazel) {
        rep->bazel_files++;
        rg_analyze_bazel_source(content, flen, rel_path, &rep->findings);
    }
    free(content);
}

static void walk_dir(const char *dir_path, const char *rel_prefix, int depth, RgScanReport *rep) {
    if (depth > RG_MAX_WALK_DEPTH) return;
    DIR *dp = opendir(dir_path);
    if (!dp) return;

    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        const char *name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;

        char full[1024], rel[1024];
        int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, name);
        int rn = rel_prefix[0]
            ? snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, name)
            : snprintf(rel, sizeof(rel), "%s", name);
        if (fn < 0 || (size_t)fn >= sizeof(full) || rn < 0 || (size_t)rn >= sizeof(rel)) {
            continue;
        }

        struct stat lst;
        if (lstat(full, &lst) != 0) continue;

        if (S_ISDIR(lst.st_mode)) {
            if (strcmp(name, ".cache") == 0 || strcmp(name, ".antt-cache") == 0 || strcmp(name, "antt_cache") == 0) {
                char msg[256];
                snprintf(msg, sizeof(msg),
                         "Stale cache directory `%.120s` present; clear it before trusting AnTT results.",
                         rel);
                rg_findings_push(&rep->findings, "BG006", "error", rel, 1, name, msg, name);
                continue;
            }
            if (strcmp(name, ".git") == 0 || strcmp(name, "__pycache__") == 0 ||
                strcmp(name, "node_modules") == 0 || strcmp(name, "bazel-bin") == 0 ||
                strcmp(name, "bazel-out") == 0) {
                continue;
            }
            walk_dir(full, rel, depth + 1, rep);
        } else if (S_ISREG(lst.st_mode) || S_ISLNK(lst.st_mode)) {
            scan_single_file(full, rel, rep);
        }
    }
    closedir(dp);
}

bool rg_scan_path(const char *target_path, RgScanReport *rep) {
    struct stat st;
    if (stat(target_path, &st) != 0) return false;
    if (S_ISREG(st.st_mode)) {
        const char *base = strrchr(target_path, '/');
        scan_single_file(target_path, base ? base + 1 : target_path, rep);
        return true;
    }
    if (S_ISDIR(st.st_mode)) {
        walk_dir(target_path, "", 0, rep);
        return true;
    }
    return false;
}
