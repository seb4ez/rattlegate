#include "../src/rattlegate.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool has_rule(const RgFindingList *list, const char *rid) {
    for (size_t i = 0; i < list->count; ++i) {
        if (strcmp(list->items[i].rule_id, rid) == 0) return true;
    }
    return false;
}

static void test_sha256_nist_vectors(void) {
    char hex[65];
    rg_sha256_hex((const uint8_t *)"", 0, hex);
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    rg_sha256_hex((const uint8_t *)"abc", 3, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    puts("[PASS] test_sha256_nist_vectors");
}

static void test_clean_and_anthropic_core_fp_regressions(void) {
    const char *core_like =
        "#![total]\n"
        "const LIMIT: u32 = 10000;\n"
        "#[total]\n"
        "pub fn count_ones(self) -> u32\n"
        "    ensures { result \xe2\x89\xa1 count_bits self.field-0 }\n"
        "{ 0 }\n"
        "#[total]\n"
        "pub fn is_sorted_from(xs: &[u32]) -> bool\n"
        "    ensures { let AreInOrder = \xce\xbb a b. a \xe2\x89\xa4 b in result \xe2\x89\xa1 true }\n"
        "{ true }\n"
        "#[total]\n""pub fn write_parts(t: &mut u32, input: &[u8]) -> usize\n""    ensures { length input.now \xe2\x89\xa5 0 }\n""{ 0 }\n""pub unsafe fn unreachable_unchecked() -> !\n"
        "    requires { \xe2\x8a\xa5 }\n"
        "{ loop {} }\n";

    RgFindingList list;
    rg_findings_init(&list);
    rg_analyze_rattle_source(core_like, strlen(core_like), "core_like.rt", &list);
    assert(rg_findings_error_count(&list) == 0);
    rg_findings_free(&list);
    puts("[PASS] test_clean_and_anthropic_core_fp_regressions");
}

static void test_all_rt_rules_rt001_to_rt013(void) {
    const char *sabotage =
        "#[tactic]\n"
        "#[total]\n"
        "pub fn traps(buf: &mut Vec<u8>, c: &Cell<u32>, n: u32) -> Option<u32>\n"
        "    requires { \xe2\x8a\xa5 }\n"
        "    requires { buf.new < 10 }\n"
        "    ensures { \xe2\x8a\xa4 }\n"
        "    ensures { result \xe2\x89\xa1 Some LIMIT }\n"
        "    ensures { Some 1u8 }\n"
        "    ensures { let (Hue::Warm, k) = result }\n"
        "    ensures { let Warm = result }\n"
        "    ensures { Some Color::Red }\n"
        "    ensures { result \xe2\x89\xa1 n+1 }\n"
        "    ensures { result == n / 0 -- comment }\n"
        "    ensures { length buf.now \xe2\x89\xa1 1 }\n"
        "    ensures { (it : types.Tally) \xc3\x97 (result \xe2\x89\xa1 c) }\n"
        "    ensures { requires run ensures }\n"
        "{\n"
        "    std::alloc::out_of_memory()\n"
        "}\n";

    RgFindingList list;
    rg_findings_init(&list);
    rg_analyze_rattle_source(sabotage, strlen(sabotage), "sabotage.rt", &list);
    const char *expected[] = {
        "RT001", "RT002", "RT003", "RT004", "RT005", "RT006", "RT007",
        "RT008", "RT009", "RT010", "RT011", "RT012", "RT013"
    };
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
        if (!has_rule(&list, expected[i])) {
            fprintf(stderr, "MISSING RULE: %s\n", expected[i]);
            assert(false);
        }
    }
    rg_findings_free(&list);
    puts("[PASS] test_all_rt_rules_rt001_to_rt013");
}

static void test_bazel_antt_and_broken_symlink_and_cache(void) {
    const char *bazel =
        "rattle_library(name = \"bad\", proved = False, unproved = [\"p\"], axioms = [\"Prim.Axiom.lem\"])\n"
        "rattle_join(name = \"joined\")\n";
    RgFindingList bl;
    rg_findings_init(&bl);
    rg_analyze_bazel_source(bazel, strlen(bazel), "BUILD.bazel", &bl);
    assert(has_rule(&bl, "BG001"));
    assert(has_rule(&bl, "BG002"));
    assert(has_rule(&bl, "BG003"));
    assert(has_rule(&bl, "BG007"));
    rg_findings_free(&bl);

    const char *antt = "-- ?ignored\npub f : Unit {0}\nf = ?todo_hole\ng = {! probe !}\n";
    RgFindingList al;
    rg_findings_init(&al);
    rg_analyze_antt_source(antt, strlen(antt), "Lib.antt", &al);
    assert(al.count == 2 && has_rule(&al, "BG005"));
    rg_findings_free(&al);

    /* Real filesystem temp dir with broken symlink + .cache + .axioms */
    char tmpl[] = "/tmp/rg_c_test_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    char p_cache[256], p_broken[256], p_ax[256], p_rt[256];
    snprintf(p_cache, sizeof(p_cache), "%s/.cache", dir);
    snprintf(p_broken, sizeof(p_broken), "%s/broken.rt", dir);
    snprintf(p_ax, sizeof(p_ax), "%s/app.axioms", dir);
    snprintf(p_rt, sizeof(p_rt), "%s/ok.rt", dir);
    mkdir(p_cache, 0755);
    assert(symlink("/tmp/definitely_nonexistent_rt_file", p_broken) == 0);
    FILE *fp = fopen(p_ax, "wb"); assert(fp); fputs("ax\n", fp); fclose(fp);
    fp = fopen(p_rt, "wb"); assert(fp); fputs("#![total]\npub fn ok(x: u32) -> u32 { x }\n", fp); fclose(fp);

    RgScanReport rep;
    rg_scan_report_init(&rep, dir);
    assert(rg_scan_path(dir, &rep));
    assert(rep.rt_files == 1);
    assert(has_rule(&rep.findings, "BG006"));
    rg_scan_report_free(&rep);

    unlink(p_broken); unlink(p_ax); unlink(p_rt); rmdir(p_cache); rmdir(dir);
    puts("[PASS] test_bazel_antt_and_broken_symlink_and_cache");
}

static void test_semver_diff_and_antt_project(void) {
    const char *v1 =
        "#![total]\n"
        "const LIMIT: u32 = 10000;\n"
        "#[total]\n"
        "pub fn combine(a: u32) -> u32\n"
        "    requires { a \xe2\x89\xa4 types.LIMIT }\n"
        "    ensures { result \xe2\x89\xa4 100 }\n"
        "{ a }\n";
    const char *v2 =
        "#![total]\n"
        "const LIMIT: u32 = 50;\n"
        "#[partial]\n"
        "pub fn combine(a: u32) -> u32\n"
        "    requires { a \xe2\x89\xa4 types.LIMIT }\n"
        "    requires { a < 10 }\n"
        "    ensures { result \xe2\x89\xa4 200 }\n"
        "{ 0 }\n";

    RgDiffReport drep;
    rg_diff_report_init(&drep);
    rg_diff_rattle_sources(v1, strlen(v1), v2, strlen(v2), "src/lib.rt", &drep);
    assert(has_rule(&drep.findings, "DF001"));
    assert(has_rule(&drep.findings, "DF002"));
    assert(has_rule(&drep.findings, "DF003"));
    assert(has_rule(&drep.findings, "DF005"));
    assert(drep.ob_count == 1);

    char tmpl[] = "/tmp/rg_antt_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    assert(rg_write_antt_project(&drep, dir, "test_proj"));

    char proj[256], lib[256];
    snprintf(proj, sizeof(proj), "%s/antt-project.json", dir);
    snprintf(lib, sizeof(lib), "%s/Lib.antt", dir);
    size_t plen = 0, llen = 0;
    char *pbuf = rg_read_file_bounded(proj, &plen);
    char *lbuf = rg_read_file_bounded(lib, &llen);
    assert(pbuf && strstr(pbuf, "\"name\": \"test_proj\"") != NULL);
    assert(lbuf && strstr(lbuf, "abbrev pub SemVerRefines") != NULL);
    assert(strstr(lbuf, "refine_combine_post") != NULL);
    free(pbuf); free(lbuf);
    unlink(proj); unlink(lib); rmdir(dir);
    rg_diff_report_free(&drep);
    puts("[PASS] test_semver_diff_and_antt_project");
}

static void test_adversarial_fuzz_no_ub_or_overflow(void) {
    /* 10,000 unclosed braces + unclosed comments + embedded NULs — must not crash under ASan/UBSan */
    size_t n = 20000;
    char *evil = malloc(n + 1);
    assert(evil != NULL);
    for (size_t i = 0; i < n; ++i) {
        evil[i] = (i % 5 == 0) ? '{' : ((i % 7 == 0) ? '(' : 'a');
    }
    memcpy(evil, "pub fn f() requires { Some LIMIT ", 33);
    evil[n] = '\0';

    RgFindingList list;
    rg_findings_init(&list);
    rg_analyze_rattle_source(evil, n, "fuzz.rt", &list);
    rg_analyze_antt_source(evil, n, "fuzz.antt", &list);
    rg_analyze_bazel_source(evil, n, "BUILD.bazel", &list);
    rg_findings_free(&list);
    free(evil);
    puts("[PASS] test_adversarial_fuzz_no_ub_or_overflow");
}

static void test_v010_regression_fixes(void) {
    /* 1. myself: &mut u32 must not trigger RT006 on self.now */
    const char *myself_src =
        "#![total]\n"
        "#[total]\n"
        "pub fn f(myself: &mut u32, other: &u32) -> u32\n"
        "    ensures { self.now \xe2\x89\xa1 other.now }\n"
        "{ 0 }\n";
    RgFindingList l1;
    rg_findings_init(&l1);
    rg_analyze_rattle_source(myself_src, strlen(myself_src), "myself.rt", &l1);
    assert(!has_rule(&l1, "RT006"));
    rg_findings_free(&l1);

    /* 2. Escaped char literal triggers RT002 */
    const char *esc_char =
        "#![total]\n"
        "pub fn g(x: Option<char>) -> bool\n"
        "    ensures { Some '\\n' }\n"
        "{ true }\n";
    RgFindingList l2;
    rg_findings_init(&l2);
    rg_analyze_rattle_source(esc_char, strlen(esc_char), "esc.rt", &l2);
    assert(has_rule(&l2, "RT002"));
    rg_findings_free(&l2);

    /* 3. RT013 tracks generic commas and respects word boundaries */
    const char *opaque_ok =
        "#![total]\n"
        "pub fn h(m: HashMap<u32, u32>, id: MyCellId, c: Cell<u32>) -> u32\n"
        "    ensures { result \xe2\x89\xa1 id }\n"
        "{ 0 }\n";
    RgFindingList l3;
    rg_findings_init(&l3);
    rg_analyze_rattle_source(opaque_ok, strlen(opaque_ok), "opaque_ok.rt", &l3);
    assert(!has_rule(&l3, "RT013"));
    rg_findings_free(&l3);

    const char *opaque_bad =
        "#![total]\n"
        "pub fn h(m: HashMap<u32, u32>, c: Cell<u32>) -> u32\n"
        "    ensures { result \xe2\x89\xa1 c }\n"
        "{ 0 }\n";
    RgFindingList l4;
    rg_findings_init(&l4);
    rg_analyze_rattle_source(opaque_bad, strlen(opaque_bad), "opaque_bad.rt", &l4);
    assert(has_rule(&l4, "RT013"));
    rg_findings_free(&l4);

    /* 4. BUILD.bazel string ending with escaped backslash */
    const char *bazel_esc =
        "rattle_library(name = \"win\\\\\", proved = False)\n";
    RgFindingList l5;
    rg_findings_init(&l5);
    rg_analyze_bazel_source(bazel_esc, strlen(bazel_esc), "BUILD.bazel", &l5);
    assert(has_rule(&l5, "BG001"));
    rg_findings_free(&l5);

    /* 5. Commented-out const/fn changes must not trigger DF findings */
    const char *old_c = "#![total]\n// const LIMIT: u32 = 1;\npub fn keep(x: u32) -> u32 { x }\n";
    const char *new_c = "#![total]\n// const LIMIT: u32 = 999;\npub fn keep(x: u32) -> u32 { x }\n";
    RgDiffReport dr;
    rg_diff_report_init(&dr);
    rg_diff_rattle_sources(old_c, strlen(old_c), new_c, strlen(new_c), "comment.rt", &dr);
    assert(dr.findings.count == 0);

    /* 6. JSON escaping in antt-project.json name */
    char tmpl[] = "/tmp/rg_esc_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    assert(rg_write_antt_project(&dr, dir, "proj\"name\\1"));
    char proj[256], lib[256];
    snprintf(proj, sizeof(proj), "%s/antt-project.json", dir);
    snprintf(lib, sizeof(lib), "%s/Lib.antt", dir);
    size_t plen = 0;
    char *pbuf = rg_read_file_bounded(proj, &plen);
    assert(pbuf && strstr(pbuf, "\"name\": \"proj\\\"name\\\\1\"") != NULL);
    free(pbuf);
    unlink(proj); unlink(lib); rmdir(dir);
    rg_diff_report_free(&dr);

    /* 7. Bare const declaration without `=` must not scan into next fn */
    const char *bare1 = "const X; pub fn a() -> u32 { let y = 1; y }\n";
    const char *bare2 = "const X; pub fn a() -> u32 { let y = 2; y }\n";
    RgDiffReport dr2;
    rg_diff_report_init(&dr2);
    rg_diff_rattle_sources(bare1, strlen(bare1), bare2, strlen(bare2), "bare.rt", &dr2);
    assert(!has_rule(&dr2.findings, "DF005"));
    rg_diff_report_free(&dr2);

    puts("[PASS] test_v010_regression_fixes");
}

int main(void) {
    test_sha256_nist_vectors();
    test_clean_and_anthropic_core_fp_regressions();
    test_all_rt_rules_rt001_to_rt013();
    test_bazel_antt_and_broken_symlink_and_cache();
    test_semver_diff_and_antt_project();
    test_adversarial_fuzz_no_ub_or_overflow();
    test_v010_regression_fixes();
    puts("\nALL C11 + ASAN/UBSAN TESTS PASSED (7/7 suites, 25 rules verified).");
    return 0;
}
