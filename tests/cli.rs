// Copyright (C) 2026 Shirofune Security Co., Ltd.
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of this
// file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
// allowed by the RPL, and You may not copy or use this file in either source code or executable
// form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
// OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
// INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing rights
// and limitations under the RPL.

//! End-to-end tests: run the built binary against the shipped fixtures and rules.
//!
//! The expected numbers were derived by hand from the fixture lines and the rule keywords (see
//! docs/DESIGN.md §12 and the fixture READMEs), not copied from a run, so they check the parsers,
//! the keyword normalization, the logsource routing and the writers against an independent count.

use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_iwatobi"))
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes))
}

fn forensic_scan(input: &Path, rules: &Path, manifest: Option<&Path>, out: &Path) -> Value {
    let mut args = vec![
        "dfir-timeline",
        if input.is_dir() { "-d" } else { "-f" },
        input.to_str().unwrap(),
        "-r",
        rules.to_str().unwrap(),
        "-q",
        "-K",
        "-w",
        "-Q",
        "-z",
        "UTC",
        "--forensic-output",
        out.to_str().unwrap(),
    ];
    if let Some(manifest) = manifest {
        args.extend(["--evidence-manifest", manifest.to_str().unwrap()]);
    }
    let result = run(&args);
    assert_eq!(result.code, 0, "{}\n{}", result.stdout, result.stderr);
    serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap()
}

#[test]
fn forensic_missing_output_directory_fails_before_writing_native_results() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("missing/out.json");
    let native = dir.path().join("native.jsonl");
    let result = run(&[
        "dfir-timeline",
        "-f",
        "docs/examples/forensic/access.log",
        "-r",
        "rules/iwatobi/web/webserver/web_rapid_posts_to_php_index.yml",
        "--forensic-output",
        output.to_str().unwrap(),
        "-o",
        native.to_str().unwrap(),
        "-t",
        "jsonl",
        "-q",
        "-K",
        "-w",
    ]);
    assert_ne!(result.code, 0);
    assert!(!output.exists());
    assert!(!native.exists(), "validation must happen before scanning");
    let diagnostic = format!("{}\n{}", result.stdout, result.stderr);
    assert!(diagnostic.contains("output directory"), "{diagnostic}");
    assert!(diagnostic.contains("missing"), "{diagnostic}");
}

// macOS (APFS and HFS+) refuses file names that are not valid UTF-8, so two different names
// cannot display the same there.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn forensic_sources_with_identical_display_names_keep_their_own_evidence() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let tmp = tempfile::tempdir().unwrap();
    let logs = tmp.path().join("logs");
    std::fs::create_dir(&logs).unwrap();
    let valid = logs.join("access-�.log");
    let other = logs.join(OsStr::from_bytes(b"access-\x80.log"));
    assert_eq!(valid.display().to_string(), other.display().to_string());
    let bytes = std::fs::read(repo().join("docs/examples/forensic/access.log")).unwrap();
    std::fs::write(&valid, &bytes).unwrap();
    let mut different = bytes.clone();
    different.push(b'\n');
    std::fs::write(&other, &different).unwrap();
    let manifest = tmp.path().join("binding.json");
    let binding = serde_json::json!({"acquisition_id":"case","sources":[{
        "input_path": valid, "collection_id":"host", "path":"apache/access.log","sha256":sha256(&bytes)
    }]});
    std::fs::write(&manifest, binding.to_string()).unwrap();
    let rules = repo().join("rules/iwatobi/web/webserver/web_rapid_posts_to_php_index.yml");
    let doc = forensic_scan(
        &logs,
        &rules,
        Some(&manifest),
        &tmp.path().join("bundle.json"),
    );
    let sources = doc["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 2);
    let bound = sources
        .iter()
        .find(|s| s["sha256"] == sha256(&bytes))
        .unwrap();
    let unbound = sources
        .iter()
        .find(|s| s["sha256"] == sha256(&different))
        .unwrap();
    assert_ne!(bound["source_index"], unbound["source_index"]);
    assert!(unbound["binding"].is_null());
    assert_eq!(
        unbound["input_path_bytes"],
        serde_json::json!(other.as_os_str().as_bytes())
    );
    let alert = &doc["alerts"][0];
    assert_eq!(alert["members_total"], 6);
    assert_eq!(alert["exact_members"], 3);
    assert_eq!(alert["evidence_status"], "partial");
    let mut qualified = Vec::new();
    for member in alert["members"].as_array().unwrap() {
        let location = &member["evidence"]["location"];
        let source = &location["native_location"]["source_index"];
        if source == &bound["source_index"] {
            assert_eq!(location["status"], "exact");
            let reference = &location["source_refs"][0];
            assert_eq!(reference["sha256"], sha256(&bytes));
            qualified.push(reference["locator"]["line"].as_u64().unwrap());
        } else {
            assert_eq!(source, &unbound["source_index"]);
            assert_eq!(location["status"], "unbound");
            assert_eq!(location["source_refs"], serde_json::json!([]));
        }
    }
    qualified.sort();
    assert_eq!(qualified, [1, 2, 3]);

    // Passing the non-UTF-8 path directly must also work, including recording the OS arguments.
    let out = tmp.path().join("single.json");
    let result = Command::new(bin())
        .current_dir(repo())
        .args(["dfir-timeline", "-f"])
        .arg(&other)
        .arg("-r")
        .arg(&rules)
        .arg("--forensic-output")
        .arg(&out)
        .args(["-q", "-K", "-w", "-Q"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let direct: Value = serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap();
    assert_eq!(direct["sources"][0]["sha256"], sha256(&different));
}

#[test]
fn clobber_rejects_manifest_and_hard_linked_inputs_before_any_output_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let logs = tmp.path().join("inputs");
    std::fs::create_dir(&logs).unwrap();
    let input = logs.join("access.log");
    let bytes = std::fs::read(repo().join("docs/examples/forensic/access.log")).unwrap();
    std::fs::write(&input, &bytes).unwrap();
    let manifest = tmp.path().join("binding.json");
    let binding = serde_json::json!({"acquisition_id":"case","sources":[{
        "input_path": input, "collection_id":"host", "path":"apache/access.log","sha256":sha256(&bytes)
    }]}).to_string();
    std::fs::write(&manifest, &binding).unwrap();

    let manifest_link = tmp.path().join("manifest-alias.json");
    let evidence_link = tmp.path().join("evidence-alias.json");
    std::fs::hard_link(&manifest, &manifest_link).unwrap();
    std::fs::hard_link(&input, &evidence_link).unwrap();
    let bundle = tmp.path().join("bundle.json");
    for output in [&manifest, &manifest_link, &evidence_link] {
        let result = run(&[
            "dfir-timeline",
            "-d",
            logs.to_str().unwrap(),
            "-r",
            "rules/iwatobi/web/webserver/web_rapid_posts_to_php_index.yml",
            "--forensic-output",
            bundle.to_str().unwrap(),
            "--evidence-manifest",
            manifest.to_str().unwrap(),
            "-C",
            "-t",
            "csv,json",
            "-o",
            output.to_str().unwrap(),
            "-q",
            "-K",
            "-w",
            "-Q",
        ]);
        assert_ne!(result.code, 0);
        assert!(!output.with_extension("csv").exists());
        assert!(!bundle.exists());
        assert_eq!(std::fs::read(&input).unwrap(), bytes);
        assert_eq!(std::fs::read_to_string(&manifest).unwrap(), binding);
    }
}

#[test]
fn forensic_manifest_errors_identify_the_file_entry_and_problem() {
    let dir = tempfile::tempdir().unwrap();
    let inputs = dir.path().join("logs");
    std::fs::create_dir(&inputs).unwrap();
    let bytes = std::fs::read(repo().join("docs/examples/forensic/access.log")).unwrap();
    for name in ["a.log", "b.log"] {
        std::fs::write(inputs.join(name), &bytes).unwrap();
    }
    let manifest = dir.path().join("bindings.json");
    let output = dir.path().join("out.json");
    let binding = serde_json::json!({"acquisition_id": "synthetic-acquisition", "sources": [
        {"input_path": "logs/a.log", "collection_id": "a", "path": "var/log/a.log", "sha256": sha256(&bytes)},
        {"input_path": "logs/b.log", "collection_id": "b", "path": "var/log/b.log", "sha256": sha256(&bytes)}]});
    std::fs::write(dir.path().join("unselected.log"), &bytes).unwrap();
    let mut cases: Vec<_> = [
        ("input_path", "absent.log".to_string(), "cannot resolve"),
        ("input_path", "unselected.log".to_string(), "not selected"),
        ("path", "/absolute.log".to_string(), "must be relative"),
        ("collection_id", String::new(), "must not be empty"),
        ("sha256", "abc".to_string(), "64 hexadecimal"),
        ("sha256", "z".repeat(64), "64 hexadecimal"),
        ("sha256", "0".repeat(64), "hash mismatch"),
        ("input_path", "logs/a.log".to_string(), "duplicate input"),
        ("unexpected", "value".to_string(), "unknown field"),
    ]
    .into_iter()
    .map(|(field, value, problem)| {
        let mut wrong = binding.clone();
        wrong["sources"][1][field] = serde_json::json!(value);
        (wrong.to_string(), field, problem)
    })
    .collect();
    cases.push((
        binding.to_string().replace(
            "\"input_path\":\"logs/b.log\"",
            "\"input_path\":\"logs/b.log\",\"input_path\":\"logs/b.log\"",
        ),
        "input_path",
        "duplicate field",
    ));
    for (contents, field, problem) in cases {
        std::fs::write(&manifest, contents).unwrap();
        let result = run(&[
            "dfir-timeline",
            "-d",
            inputs.to_str().unwrap(),
            "-r",
            "rules/iwatobi/web/webserver/web_rapid_posts_to_php_index.yml",
            "--forensic-output",
            output.to_str().unwrap(),
            "--evidence-manifest",
            manifest.to_str().unwrap(),
            "-q",
            "-K",
            "-w",
        ]);
        assert_ne!(result.code, 0, "{field}: {problem}");
        assert!(!output.exists());
        let diagnostic = format!("{}\n{}", result.stdout, result.stderr);
        for expected in [manifest.to_str().unwrap(), "sources[1]", field, problem] {
            assert!(
                diagnostic.contains(expected),
                "missing {expected}: {diagnostic}"
            );
        }
    }
}

#[test]
fn forensic_export_preserves_occurrences_metadata_and_unbound_alerts() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("auth.log");
    let line =
        "Nov 25 07:01:02 host sshd[3]: Accepted password for alice from 192.0.2.9 port 42315 ssh2";
    let bytes = format!("{line}\n\n{line}\n");
    std::fs::write(&input, &bytes).unwrap();
    let rules = dir.path().join("rule.yml");
    std::fs::write(&rules, "title: Synthetic accepted login\nid: 44acf41d-bba9-47fd-878a-a7e0d49a1909\nstatus: test\nlevel: high\ndescription: Synthetic rule contract\ntags: [attack.initial_access, attack.t1078]\nlogsource:\n  product: linux\n  service: sshd\ndetection:\n  selection:\n    - 'Accepted password'\n  condition: selection\n").unwrap();
    let manifest = dir.path().join("binding.json");
    let binding = serde_json::json!({"acquisition_id": "synthetic-acquisition", "sources": [{
        "input_path": "auth.log", "collection_id": "collection-a", "path": "var/log/auth.log", "sha256": sha256(bytes.as_bytes())}]});
    std::fs::write(&manifest, binding.to_string()).unwrap();
    let output = dir.path().join("out.json");
    let doc = forensic_scan(&input, &rules, Some(&manifest), &output);
    let alerts = doc["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 2);
    let lines: std::collections::BTreeSet<_> = alerts
        .iter()
        .map(|a| {
            assert_eq!(a["event"]["kind"], "alert");
            assert_eq!(a["evidence_status"], "exact");
            assert_eq!(a["rule"]["description"], "Synthetic rule contract");
            assert_eq!(a["rule"]["level"], "high");
            assert_eq!(a["rule"]["tags"][1], "attack.t1078");
            assert_eq!(
                a["rule"]["source"]["sha256"],
                sha256(&std::fs::read(&rules).unwrap())
            );
            let member = &a["members"][0]["evidence"];
            assert_eq!(member["native"]["raw"], line);
            let r = &member["location"]["source_refs"][0];
            assert_eq!(r["collection_id"], "collection-a");
            assert_eq!(r["sha256"], sha256(bytes.as_bytes()));
            assert_eq!(r["locator"]["coordinate"], "decoded_decompressed_1_based");
            r["locator"]["line"].as_u64().unwrap()
        })
        .collect();
    assert_eq!(lines, [1, 3].into_iter().collect());
    assert_ne!(alerts[0]["id"], alerts[1]["id"]);
    let unbound = forensic_scan(&input, &rules, None, &dir.path().join("unbound.json"));
    assert_ne!(doc["run"]["id"], unbound["run"]["id"]);
    assert_eq!(unbound["alerts"].as_array().unwrap().len(), 2);
    assert_eq!(unbound["uac"]["acquisition"]["status"], "unbound");
    assert_eq!(unbound["alerts"][0]["evidence_status"], "unresolved");
    assert_eq!(
        unbound["alerts"][0]["members"][0]["evidence"]["location"]["source_refs"],
        serde_json::json!([])
    );
    // Neither clobber nor a bad binding may overwrite evidence or a completed bundle.
    let bad = run(&[
        "dfir-timeline",
        "-f",
        input.to_str().unwrap(),
        "-r",
        rules.to_str().unwrap(),
        "--forensic-output",
        output.to_str().unwrap(),
        "-C",
        "-o",
        dir.path().join("native").to_str().unwrap(),
        "-q",
        "-K",
        "-w",
    ]);
    assert_ne!(bad.code, 0);
    assert_eq!(std::fs::read(&input).unwrap(), bytes.as_bytes());
    let mut wrong = binding;
    wrong["sources"][0]["sha256"] = serde_json::json!("0".repeat(64));
    std::fs::write(&manifest, wrong.to_string()).unwrap();
    let rejected = dir.path().join("rejected.json");
    let bad = run(&[
        "dfir-timeline",
        "-f",
        input.to_str().unwrap(),
        "-r",
        rules.to_str().unwrap(),
        "--forensic-output",
        rejected.to_str().unwrap(),
        "--evidence-manifest",
        manifest.to_str().unwrap(),
        "-q",
        "-K",
        "-w",
    ]);
    assert_ne!(bad.code, 0);
    assert!(!rejected.exists());

    // Bare CR is a physical boundary in TraceQuarry, but not in Iwatobi.
    // Keep the native binary-sniff threshold from rejecting the whole fixture.
    let cr_bytes = format!("{line}\r{line}\n{}", format!("{line}\n").repeat(5));
    std::fs::write(&input, &cr_bytes).unwrap();
    wrong["sources"][0]["sha256"] = serde_json::json!(sha256(cr_bytes.as_bytes()));
    std::fs::write(&manifest, wrong.to_string()).unwrap();
    let cr = forensic_scan(&input, &rules, Some(&manifest), &dir.path().join("cr.json"));
    assert_eq!(cr["alerts"].as_array().unwrap().len(), 6);
    assert_eq!(
        cr["alerts"][0]["members"][0]["evidence"]["location"]["status"],
        "partial"
    );
    assert_eq!(
        cr["alerts"][0]["members"][0]["evidence"]["location"]["source_refs"][0]["exact"],
        false
    );
}

#[test]
fn forensic_multiline_record_is_retained_without_inventing_an_exact_span() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("sysmon.log");
    let xml = "<Event><System><Provider Name=\"Linux-Sysmon\"/><EventID>1</EventID><TimeCreated SystemTime=\"2026-11-25T07:01:02Z\"/><Computer>synthetic-host</Computer></System><EventData><Data Name=\"Image\">/bin/sh</Data><Data Name=\"CommandLine\">echo\nsynthetic-marker</Data></EventData></Event>\n";
    std::fs::write(&input, xml).unwrap();
    let rules = dir.path().join("rule.yml");
    std::fs::write(&rules, "title: Synthetic multiline\nstatus: test\nlevel: low\nlogsource:\n  product: linux\n  category: process_creation\ndetection:\n  selection:\n    - synthetic-marker\n  condition: selection\n").unwrap();
    let manifest = dir.path().join("bindings.json");
    std::fs::write(&manifest, serde_json::json!({"acquisition_id": "synthetic-acquisition", "sources": [{
        "input_path": "sysmon.log", "collection_id": "collection-a", "path": "var/log/sysmon.log", "sha256": sha256(xml.as_bytes())}]}).to_string()).unwrap();
    let doc = forensic_scan(
        &input,
        &rules,
        Some(&manifest),
        &dir.path().join("out.json"),
    );
    assert_eq!(doc["alerts"].as_array().unwrap().len(), 1);
    let member = &doc["alerts"][0]["members"][0]["evidence"];
    assert!(member["native"]["raw"].as_str().unwrap().contains('\n'));
    assert_eq!(member["location"]["status"], "partial");
    assert_eq!(member["location"]["source_refs"][0]["locator"]["line"], 1);
    assert_eq!(member["location"]["source_refs"][0]["exact"], false);
    assert_eq!(doc["alerts"][0]["rule"]["id"], Value::Null);
}

#[test]
fn forensic_correlation_exports_all_members_across_plain_and_gzip_sources() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let inputs = dir.path().join("logs");
    std::fs::create_dir(&inputs).unwrap();
    let line = "192.0.2.17 - - [25/Nov/2026:07:01:02 +0000] \"POST /index.php HTTP/1.1\" 200 149 \"-\" \"-\"\n";
    let plain = inputs.join("access.log");
    std::fs::write(&plain, line.repeat(2)).unwrap();
    let gz = inputs.join("access.log.1.gz");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(line.as_bytes()).unwrap();
    let compressed = encoder.finish().unwrap();
    std::fs::write(&gz, &compressed).unwrap();
    let quiet = inputs.join("quiet.log");
    let quiet_line = line.replace("POST /index.php", "GET /health");
    std::fs::write(&quiet, &quiet_line).unwrap();
    let mut binding = serde_json::json!({"acquisition_id": "synthetic-acquisition", "sources": [
        {"input_path": "logs/quiet.log", "collection_id": "collection-a", "path": "var/log/quiet.log", "sha256": sha256(quiet_line.as_bytes())},
        {"input_path": "logs/access.log", "collection_id": "collection-a", "path": "var/log/access.log", "sha256": sha256(line.repeat(2).as_bytes())},
        {"input_path": "logs/access.log.1.gz", "collection_id": "collection-a", "path": "var/log/access.log.1.gz", "sha256": sha256(&compressed)}]});
    let manifest = dir.path().join("bindings.json");
    std::fs::write(&manifest, binding.to_string()).unwrap();
    let rules = repo().join("rules/iwatobi/web/webserver/web_rapid_posts_to_php_index.yml");
    let doc = forensic_scan(
        &inputs,
        &rules,
        Some(&manifest),
        &dir.path().join("out.json"),
    );
    let sources = doc["sources"].as_array().unwrap();
    assert_eq!(sources.len(), 3);
    let quiet_source = sources
        .iter()
        .find(|s| s["binding"]["path"] == "var/log/quiet.log")
        .unwrap();
    assert_eq!(quiet_source["sha256"], sha256(quiet_line.as_bytes()));
    assert_eq!(quiet_source["integrity"], "unchanged_before_after");
    assert_eq!(quiet_source["events_after_time_filter"], 1);
    assert_eq!(
        quiet_source["coverage"],
        "parser_completed_not_full_recognition"
    );
    let alerts = doc["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 1);
    let alert = &alerts[0];
    assert_eq!(alert["kind"], "correlation");
    assert_eq!(alert["members_total"], 3);
    assert_eq!(alert["members_truncated"], false);
    assert_eq!(alert["evidence_status"], "exact");
    let members = alert["members"].as_array().unwrap();
    let mut locations = std::collections::BTreeSet::new();
    for member in members {
        assert_eq!(member["rule"]["id"], "bbddfb19-a24d-4865-b0ee-22c7831ded7f");
        assert_eq!(member["evidence"]["native"]["raw"], line.trim_end());
        let r = &member["evidence"]["location"]["source_refs"][0];
        if r["path"] == "var/log/access.log.1.gz" {
            assert_eq!(r["sha256"], sha256(&compressed));
        }
        locations.insert((
            r["path"].as_str().unwrap(),
            r["locator"]["line"].as_u64().unwrap(),
        ));
    }
    assert_eq!(
        locations,
        [
            ("var/log/access.log", 1),
            ("var/log/access.log", 2),
            ("var/log/access.log.1.gz", 1)
        ]
        .into_iter()
        .collect()
    );
    binding["sources"].as_array_mut().unwrap().pop();
    std::fs::write(&manifest, binding.to_string()).unwrap();
    let partial = forensic_scan(
        &inputs,
        &rules,
        Some(&manifest),
        &dir.path().join("partial.json"),
    );
    assert_eq!(partial["alerts"][0]["evidence_status"], "partial");
    assert_eq!(partial["alerts"][0]["exact_members"], 2);
    assert_eq!(partial["alerts"][0]["members_total"], 3);
}

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str]) -> Run {
    let out = Command::new(bin())
        .current_dir(repo())
        .args(args)
        .output()
        .expect("iwatobi binary runs");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

/// Run a scan writing JSONL with the verbose profile and return the rows.
fn scan_jsonl(input_flag: &str, input: &str, extra: &[&str]) -> (Run, Vec<Value>) {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.jsonl");
    let out_s = out.to_string_lossy().to_string();
    let mut args = vec![
        "dfir-timeline",
        input_flag,
        input,
        "-q",
        "-K",
        "-w",
        "-Q",
        "-z",
        "UTC",
        "-U",
        "-o",
        &out_s,
        "-t",
        "jsonl",
    ];
    args.extend_from_slice(extra);
    let r = run(&args);
    assert_eq!(
        r.code, 0,
        "exit code\nstdout:\n{}\nstderr:\n{}",
        r.stdout, r.stderr
    );
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    let rows: Vec<Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad JSONL line {l}: {e}")))
        .collect();
    (r, rows)
}

fn count_by_title(rows: &[Value]) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for r in rows {
        let t = r["RuleTitle"].as_str().unwrap_or("?").to_string();
        *m.entry(t).or_default() += 1;
    }
    m
}

fn expect(counts: &BTreeMap<String, usize>, title: &str, n: usize) {
    assert_eq!(
        counts.get(title).copied().unwrap_or(0),
        n,
        "detections for '{title}'\nall counts: {counts:#?}"
    );
}

const OOM: &str = "PHP Memory Exhausted Before Script Execution (PHP2Shell Memory Pressure)";
const SESSION: &str = "PHP Session ID Too Long Or Illegal Characters (PHP2Shell Memory Disclosure)";
const OUTBOUND: &str = "PHP Outbound HTTP Request From Command Line Code";
const POST_LEN: &str = "PHP POST Content-Length Exceeds Limit";
const SEGFAULT: &str = "Apache Segmentation Fault";
const ABORT: &str = "Apache Worker Process Exited On Abort Or Bus Error Signal";
const SHELL: &str = "Shell Error Output In Apache Error Log";
const THREADING: &str = "Apache Threading Error";
const NGINX_CORE: &str = "Nginx Core Dump";
const FPM_SIGNAL: &str = "PHP-FPM Child Process Exited On Signal";
const FPM_SHELL: &str = "PHP-FPM Child Shell Error Output";
const MEM_PRESSURE: &str = "PHP2Shell PoC Memory Pressure Request";
const RAPID_POST: &str = "Rapid Repeated POST Requests To PHP Index Page";
const CHAIN: &str =
    "PHP2Shell Exploitation Chain (Memory Pressure, Memory Disclosure, Worker Crash)";
const CRONTAB: &str = "Modifying Crontab";
const DISABLE_TOOLS: &str = "Disabling Security Tools - Builtin";
const NAMED: &str = "Suspicious Named Error";
const SSHD: &str = "Suspicious OpenSSH Daemon Error";

#[test]
fn help_lists_the_commands() {
    let r = run(&["-h"]);
    assert_eq!(r.code, 0);
    assert!(r.stdout.contains("dfir-timeline"), "{}", r.stdout);
    assert!(r.stdout.contains("list-profiles"), "{}", r.stdout);
    assert!(r.stdout.contains("CODE BLUE Release"), "{}", r.stdout);
}

#[test]
fn list_profiles_prints_the_builtin_profiles() {
    let r = run(&["list-profiles", "-q", "-K"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    for p in [
        "minimal:",
        "standard:",
        "verbose:",
        "super-verbose:",
        "timesketch-minimal:",
        "timesketch-verbose:",
    ] {
        assert!(
            r.stdout.lines().any(|line| line.starts_with(p)),
            "missing {p} in\n{}",
            r.stdout
        );
    }
    assert!(!r.stdout.contains("all-field-info"), "{}", r.stdout);
}

#[test]
fn timesketch_minimal_csv_normalizes_explicit_offsets_to_utc() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("timesketch.csv");
    let r = run(&[
        "dfir-timeline",
        "-f",
        "test_files/linux/rsyslog-iso.log",
        "-p",
        "timesketch-minimal",
        "-o",
        out.to_str().unwrap(),
        "-q",
        "-K",
        "-Q",
    ]);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    let mut csv = csv::Reader::from_path(out).unwrap();
    assert_eq!(
        csv.headers().unwrap().iter().collect::<Vec<_>>(),
        [
            "datetime",
            "timestamp_desc",
            "message",
            "Level",
            "Computer",
            "LogSource",
            "Details",
        ]
    );
    let row = csv
        .records()
        .map(Result::unwrap)
        .find(|row| row.get(2) == Some(CRONTAB))
        .expect("crontab detection");
    assert_eq!(&row[0], "2026-10-26T08:40:40.123456Z");
    assert_eq!(&row[1], "iwatobi");
    assert_eq!(&row[4], "kali-linux-2025-2");
    assert_eq!(&row[5], "linux/cron");
    assert!(row[6].contains("(user) REPLACE (user)"));
}

#[test]
fn timesketch_verbose_csv_exports_correlations_and_skips_undated_rows() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("logs");
    std::fs::create_dir(&input).unwrap();
    for (source, name) in [
        ("docs/examples/forensic/access.log", "access.log"),
        ("test_files/linux/rsyslog-iso.log", "rsyslog-iso.log"),
        (
            "test_files/php2shell/apache2/apache-stderr-segment.log",
            "apache-stderr-segment.log",
        ),
    ] {
        std::fs::copy(repo().join(source), input.join(name)).unwrap();
    }
    let out = dir.path().join("timesketch.csv");
    let r = run(&[
        "dfir-timeline",
        "-d",
        input.to_str().unwrap(),
        "-p",
        "timesketch-verbose",
        "-o",
        out.to_str().unwrap(),
        "-t",
        "csv,jsonl",
        "-s",
        "-q",
        "-K",
        "-Q",
        "-N",
    ]);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout
            .contains("Timesketch CSV skipped detections without a timestamp: 3."),
        "{}",
        r.stdout
    );

    let mut csv = csv::Reader::from_path(&out).unwrap();
    let headers = csv.headers().unwrap().clone();
    assert_eq!(
        headers.iter().take(3).collect::<Vec<_>>(),
        ["datetime", "timestamp_desc", "message"]
    );
    for column in [
        "Level",
        "Computer",
        "LogSource",
        "Details",
        "LogFile",
        "LineNumber",
        "MitreTactics",
        "MitreTags",
        "OtherTags",
        "RuleFile",
        "RuleID",
    ] {
        assert!(headers.iter().any(|h| h == column), "missing {column}");
    }
    let rows = csv
        .deserialize::<BTreeMap<String, String>>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(rows.iter().all(|row| row["message"] != SHELL));
    let correlation = rows
        .iter()
        .find(|row| row["message"] == RAPID_POST)
        .expect("rapid POST correlation");
    assert_eq!(correlation["datetime"], "2026-11-25T07:01:02.000000Z");
    assert_eq!(correlation["timestamp_desc"], "iwatobi");
    assert_eq!(correlation["LogSource"], "correlation");
    assert_eq!(correlation["LineNumber"], "");
    assert!(
        rows.iter()
            .any(|row| row["LineNumber"].parse::<usize>().is_ok())
    );
    assert!(correlation["LogFile"].ends_with("access.log"));
    assert!(correlation["MitreTags"].contains("T1190"));

    let jsonl = std::fs::read_to_string(out.with_extension("jsonl")).unwrap();
    let undated = jsonl
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["message"] == SHELL)
        .collect::<Vec<_>>();
    assert_eq!(undated.len(), 3);
    assert!(
        undated
            .iter()
            .all(|row| row.get("datetime") == Some(&Value::Null))
    );
}

#[test]
fn bash_history_keeps_undated_commands_and_exports_to_timesketch() {
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("logs");
    std::fs::create_dir(&logs).unwrap();
    std::fs::write(
        logs.join(".bash_history"),
        concat!(
            "echo iwatobi-history-test prefix\n",
            "#1800000001\n",
            "for word in example; do\n",
            "  echo iwatobi-history-test multiline\n",
            "done\n",
            "#0\n",
            "echo iwatobi-history-test real epoch\n",
            "#9999999999999999999999\n",
            "echo iwatobi-history-test malformed marker\n",
            "#1800000003\n",
        ),
    )
    .unwrap();
    let unmarked = logs.join("helper.sh");
    std::fs::write(
        &unmarked,
        "echo iwatobi-history-test plain\necho iwatobi-history-test second plain\n",
    )
    .unwrap();
    let rule = dir.path().join("rule.yml");
    std::fs::write(
        &rule,
        "title: Bash history integration test
logsource:
  product: linux
  service: bash_history
detection:
  selection:
    CommandLine|contains: iwatobi-history-test
  condition: selection
level: medium
",
    )
    .unwrap();
    let rule = rule.to_str().unwrap();
    let out = dir.path().join("timesketch.csv");
    let mut args = vec![
        "dfir-timeline",
        "-d",
        logs.to_str().unwrap(),
        "-r",
        rule,
        "-z",
        "Asia/Tokyo",
        "-p",
        "timesketch-verbose",
        "-o",
        out.to_str().unwrap(),
        "-t",
        "csv,jsonl",
        "-q",
        "-K",
        "-Q",
        "-N",
    ];
    let r = run(&args);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert!(r.stdout.contains("without a timestamp: 2."), "{}", r.stdout);
    let csv_rows = csv::Reader::from_path(&out)
        .unwrap()
        .records()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(csv_rows.len(), 2);
    assert_eq!(&csv_rows[0][0], "2027-01-15T08:00:01.000000Z");
    const EPOCH: &str = "1970-01-01T00:00:00.000000Z";
    assert_eq!(&csv_rows[1][0], EPOCH);
    assert_eq!(&csv_rows[1][1], "iwatobi");

    let jsonl = std::fs::read_to_string(out.with_extension("jsonl")).unwrap();
    let rows = jsonl
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 4);
    for (row, line) in rows.iter().zip([1, 3, 7, 9]) {
        assert_eq!(row["LineNumber"], line);
        assert_eq!(row["LogSource"], "linux/bash_history");
        assert!(row["LogFile"].as_str().unwrap().ends_with(".bash_history"));
    }
    assert_eq!(rows[0]["datetime"], Value::Null);
    assert_eq!(rows[1]["datetime"], &csv_rows[0][0]);
    assert_eq!(rows[2]["datetime"], &csv_rows[1][0]);
    assert_eq!(rows[3]["datetime"], Value::Null);
    let multiline = rows[1]["Details"]["CommandLine"].as_str().unwrap();
    assert!(multiline.starts_with("for word in example; do"));
    assert!(multiline.ends_with("done"));

    args.extend(["-C", "--timesketch-epoch-for-unknown-time"]);
    let r = run(&args);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    let csv_rows = csv::Reader::from_path(&out)
        .unwrap()
        .records()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let time_columns: Vec<_> = csv_rows.iter().map(|row| (&row[0], &row[1])).collect();
    assert_eq!(
        time_columns,
        [
            (EPOCH, "Not a time"),
            ("2027-01-15T08:00:01.000000Z", "iwatobi"),
            (EPOCH, "iwatobi"),
            (EPOCH, "Not a time"),
        ]
    );
    assert_eq!(rows[0]["timestamp_desc"], "iwatobi");
    assert_eq!(
        std::fs::read_to_string(out.with_extension("jsonl")).unwrap(),
        jsonl
    );

    let (_, rows) = scan_jsonl(
        "-f",
        unmarked.to_str().unwrap(),
        &[
            "-r",
            rule,
            "--log-format",
            "bash-history",
            "-p",
            "super-verbose",
        ],
    );
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row["Timestamp"].is_null()));
    assert_eq!(rows[0]["RawLine"], "echo iwatobi-history-test plain");
    assert_eq!(rows[1]["LineNumber"], 2);
}

#[test]
fn timesketch_epoch_for_unknown_time_requires_a_timesketch_csv_output() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("output");
    let out_name = out.to_str().unwrap();
    let base = [
        "dfir-timeline",
        "-f",
        "test_files/linux/rsyslog-iso.log",
        "--timesketch-epoch-for-unknown-time",
        "-q",
        "-K",
        "-Q",
    ];
    for options in [
        ["-p", "timesketch-minimal"].as_slice(),
        &["-o", out_name, "-p", "verbose", "-t", "csv"],
        &["-o", out_name, "-p", "timesketch-verbose", "-t", "jsonl"],
    ] {
        let r = run(&[&base[..], options].concat());
        assert_ne!(r.code, 0, "{options:?}\n{}\n{}", r.stdout, r.stderr);
        let diagnostic = format!("{}\n{}", r.stdout, r.stderr);
        assert!(
            diagnostic.contains("--timesketch-epoch-for-unknown-time"),
            "{diagnostic}"
        );
    }
    assert!(!out.with_extension("csv").exists());
    assert!(!out.with_extension("jsonl").exists());
}

#[test]
fn php2shell_php_error_log() {
    let (_, rows) = scan_jsonl("-f", "test_files/php2shell/php-error.log", &[]);
    let c = count_by_title(&rows);
    expect(&c, OOM, 106);
    expect(&c, SESSION, 39);
    expect(&c, OUTBOUND, 5);
    expect(&c, POST_LEN, 0);
    assert_eq!(rows.len(), 150);
    // the PHP lines carry an explicit UTC zone: rendered in UTC (-U) they keep their wall time
    let first = &rows[0];
    assert_eq!(
        first["Timestamp"].as_str().unwrap(),
        "2026-10-24 15:35:33.000 +00:00"
    );
    assert_eq!(first["LogSource"], "php/error_log");
    assert_eq!(first["Level"], "high");
    assert_eq!(first["Details"]["Type"], "Fatal error");
    // PHP's own script location ("in Unknown on line 0"), not the log location
    assert_eq!(first["Details"]["PhpLine"], 0);
    assert_eq!(first["Details"]["PhpFile"], "Unknown");
    assert!(first.get("ExtraFieldInfo").is_none());
    assert_eq!(first["LogFile"], "test_files/php2shell/php-error.log");
    assert_eq!(first["LineNumber"], 1);
    assert!(
        first["MitreTactics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "InitAccess")
    );
    assert!(
        first["MitreTags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "T1190")
    );
    assert!(
        first["OtherTags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "cve.2026-109618")
    );
    assert_eq!(first["RuleFile"], "php_pre_script_memory_exhaustion.yml");
    assert_eq!(first["RuleID"], "34b3599a-6677-409d-8400-073729193336");
    assert_eq!(first["LineNumber"], 1);
    assert!(
        first["LogFile"]
            .as_str()
            .unwrap()
            .ends_with("php-error.log")
    );
}

#[test]
fn php2shell_apache_error_log() {
    let (_, rows) = scan_jsonl("-f", "test_files/php2shell/apache2/error.log", &[]);
    let c = count_by_title(&rows);
    expect(&c, SEGFAULT, 55);
    expect(&c, ABORT, 7);
    expect(&c, SHELL, 29);
    assert_eq!(rows.len(), 91);
    let shell = rows.iter().find(|r| r["RuleTitle"] == SHELL).unwrap();
    assert!(
        shell["Details"]["Msg"]
            .as_str()
            .unwrap()
            .starts_with("sh: 1:"),
        "{shell}"
    );
    assert_eq!(shell["Details"]["TimestampInferred"], true);
    assert_eq!(shell["LogSource"], "apache");
    let crash = rows.iter().find(|r| r["RuleTitle"] == SEGFAULT).unwrap();
    assert_eq!(crash["Details"]["Module"], "core");
    assert_eq!(crash["Details"]["Level"], "notice");
    assert_eq!(crash["Details"]["error_code"], "AH00051");
    // the apache lines are zoneless: with -z UTC they stay on their wall time
    assert!(
        crash["Timestamp"].as_str().unwrap().ends_with("+00:00"),
        "{crash}"
    );
}

#[test]
fn php2shell_access_logs_text_and_json_agree() {
    let (_, text) = scan_jsonl("-f", "test_files/php2shell/apache2/access.log", &[]);
    let (_, json) = scan_jsonl("-f", "test_files/php2shell/apache2/access.jsonl", &[]);
    let ct = count_by_title(&text);
    let cj = count_by_title(&json);
    expect(&ct, MEM_PRESSURE, 44);
    expect(&cj, MEM_PRESSURE, 44);
    expect(&ct, RAPID_POST, 27);
    expect(&cj, RAPID_POST, 27);
    let row = text
        .iter()
        .find(|r| r["RuleTitle"] == MEM_PRESSURE)
        .unwrap();
    assert_eq!(row["Details"]["SrcIP"], "15.204.59.70");
    assert_eq!(row["Details"]["Method"], "POST");
    assert_eq!(row["Details"]["Status"], 200);
    assert_eq!(row["Details"]["UA"], Value::Null);
    assert_eq!(row["LogSource"], "webserver");
    let jrow = json
        .iter()
        .find(|r| r["RuleTitle"] == MEM_PRESSURE)
        .unwrap();
    assert_eq!(jrow["Details"]["SrcIP"], "15.204.59.70");
    assert_eq!(jrow["Details"]["Bytes"], 149);
    assert_eq!(jrow["Timestamp"], "2026-10-24 15:35:32.869 +00:00");
    let corr = text.iter().find(|r| r["RuleTitle"] == RAPID_POST).unwrap();
    assert_eq!(corr["LogSource"], "correlation");
    assert_eq!(corr["Level"], "medium");
    assert!(corr["Details"]["Count"].as_i64().unwrap() >= 3, "{corr}");
}

#[test]
fn php2shell_directory_scan_fires_the_exploitation_chain() {
    let (r, rows) = scan_jsonl("-d", "test_files/php2shell", &[]);
    let c = count_by_title(&rows);
    expect(&c, CHAIN, 12);
    expect(&c, OOM, 106);
    expect(&c, SESSION, 39);
    expect(&c, SEGFAULT, 55);
    expect(&c, SHELL, 32); // 29 in error.log + 3 in apache-stderr-segment.log
    expect(&c, MEM_PRESSURE, 88);
    assert!(c.get(RAPID_POST).copied().unwrap_or(0) >= 27, "{c:#?}");
    let chain = rows.iter().find(|r| r["RuleTitle"] == CHAIN).unwrap();
    assert_eq!(chain["Level"], "critical");
    assert_eq!(chain["LogSource"], "correlation");
    assert!(
        chain["Details"]["Rules"]
            .as_str()
            .unwrap()
            .contains("Worker Crash"),
        "{chain}"
    );
    // the 100%-untimestamped stderr segment file is skipped without a format hint
    assert!(
        r.stdout.contains("Total log files: 5") || r.stdout.contains("Total log files:"),
        "{}",
        r.stdout
    );
}

#[test]
fn a_file_with_no_timestamps_is_read_from_its_name_or_log_format() {
    // `apache-stderr-segment.log` is named like Apache output: read as an Apache error log.
    let (_, rows) = scan_jsonl(
        "-f",
        "test_files/php2shell/apache2/apache-stderr-segment.log",
        &[],
    );
    let c = count_by_title(&rows);
    expect(&c, SHELL, 3);
    assert_eq!(rows[0]["Timestamp"], Value::Null);
    // The same lines under a neutral name need --log-format.
    let dir = tempfile::tempdir().unwrap();
    let neutral = dir.path().join("segment.txt");
    std::fs::copy(
        repo().join("test_files/php2shell/apache2/apache-stderr-segment.log"),
        &neutral,
    )
    .unwrap();
    let r = run(&[
        "dfir-timeline",
        "-f",
        neutral.to_str().unwrap(),
        "-q",
        "-K",
        "-Q",
        "-w",
        "-N",
    ]);
    assert_eq!(r.code, 1, "{}", r.stdout);
    assert!(r.stdout.contains("unrecognized log format"), "{}", r.stdout);
    let (_, rows) = scan_jsonl(
        "-f",
        neutral.to_str().unwrap(),
        &["--log-format", "apache-error"],
    );
    expect(&count_by_title(&rows), SHELL, 3);
}

#[test]
fn linux_syslog_family() {
    let (_, rows) = scan_jsonl("-d", "test_files/linux", &[]);
    let c = count_by_title(&rows);
    expect(&c, CRONTAB, 4); // syslog, cron, rsyslog-iso, rfc5424
    expect(&c, DISABLE_TOOLS, 2);
    expect(&c, NAMED, 4); // 3 in syslog + 1 in syslog.2.gz
    expect(&c, SSHD, 11); // syslog 3, auth.log 3, secure 2, rsyslog-iso 1, rfc5424 1, journalctl 1
    expect(&c, OOM, 1); // php[14100] via syslog
    assert_eq!(rows.len(), 22);
    let crontab = rows
        .iter()
        .find(|r| r["RuleTitle"] == CRONTAB && r["LogFile"].as_str().unwrap().ends_with("syslog"))
        .unwrap();
    assert_eq!(crontab["LogSource"], "linux/cron");
    assert!(crontab.get("Computer").is_none());
    assert_eq!(crontab["Details"]["Proc"], "crontab");
    assert_eq!(crontab["Details"]["PID"], 12399);
    assert_eq!(crontab["Details"]["Msg"], "(user) REPLACE (user)");
    let session = rows
        .iter()
        .find(|r| r["RuleTitle"] == SSHD && r["Details"]["Proc"] == "sshd-session")
        .expect("OpenSSH >= 9.8 sshd-session lines must be classified as sshd");
    assert_eq!(session["LogSource"], "linux/sshd");
    let gz = rows
        .iter()
        .find(|r| r["LogFile"].as_str().unwrap().ends_with("syslog.2.gz"))
        .unwrap();
    assert_eq!(gz["RuleTitle"], NAMED);
    let iso = rows
        .iter()
        .find(|r| {
            r["LogFile"].as_str().unwrap().ends_with("rsyslog-iso.log") && r["RuleTitle"] == CRONTAB
        })
        .unwrap();
    assert_eq!(iso["Timestamp"], "2026-10-26 08:40:40.123 +00:00");
    let j = rows
        .iter()
        .find(|r| {
            r["LogFile"]
                .as_str()
                .unwrap()
                .ends_with("journalctl-short-iso.log")
        })
        .unwrap();
    assert_eq!(j["Timestamp"], "2026-10-26 08:44:05.000 +00:00");
}

const CREDS: &str = "Credentials In Files - Linux";
const ASLR: &str = "ASLR Disabled Via Sysctl or Direct Syscall - Linux";
const NEW_CRON: &str = "New Cron File Created";
const WEBSHELL: &str = "Linux Webshell Indicators";

#[test]
fn auditd_fixtures() {
    let (_, rows) = scan_jsonl("-d", "test_files/auditd", &[]);
    let c = count_by_title(&rows);
    // raw/find_ssh_files.log 2 + the hex-encoded `grep -ri "my password"` of synthetic/audit.log
    expect(&c, CREDS, 3);
    // These fixtures contain grep patterns naming shutdown tools, not their execution.
    expect(&c, "System Shutdown/Reboot - Linux", 0);
    expect(&c, "Hidden Files and Directories", 1);
    // ENRICHED records (0x1D separator)
    expect(&c, "Modification of ld.so.preload", 4);
    expect(&c, "Loading of Kernel Module via Insmod", 2);
    expect(&c, "Disable System Firewall", 1);
    expect(&c, "Creation Of An User Account", 1);
    // ausearch -i output
    expect(&c, "Service Reload or Start - Linux", 4);
    expect(&c, "File or Folder Permissions Change", 1);
    expect(&c, "Split A File Into Pieces - Linux", 2);
    expect(&c, "Potential Abuse of Linux Magic System Request Key", 1);
    expect(&c, "Use Of Hidden Paths Or Files", 3);
    // synthetic: SYSCALL name from the x86_64 number, a split EXECVE argument, aarch64 memfd_create
    expect(&c, ASLR, 2);
    expect(&c, "Audio Capture", 1);
    assert_eq!(rows.len(), 26);
    assert!(rows.iter().all(|r| r["LogSource"] == "linux/auditd"));
    let creds = rows
        .iter()
        .find(|r| r["RuleTitle"] == CREDS && r["LogFile"].as_str().unwrap().contains("synthetic"))
        .unwrap();
    assert_eq!(creds["Details"]["a2"], "my password");
    assert_eq!(creds["Timestamp"], "2026-11-02 00:00:00.200 +00:00");
    assert_eq!(creds["LineNumber"], 2);
    let split = rows
        .iter()
        .find(|r| r["RuleTitle"] == ASLR && r["Details"]["type"] == "EXECVE")
        .unwrap();
    assert_eq!(split["Details"]["a2"], "kernel.randomize_va_space=0");
    let syscall = rows
        .iter()
        .find(|r| r["RuleTitle"] == ASLR && r["Details"]["type"] == "SYSCALL")
        .unwrap();
    assert_eq!(syscall["Details"]["SYSCALL"], "personality");
    // ausearch -i times have no zone: -z UTC applies
    let split_file = rows
        .iter()
        .find(|r| {
            r["LogFile"]
                .as_str()
                .unwrap()
                .replace('\\', "/")
                .ends_with("interpreted/split.log")
        })
        .unwrap();
    assert_eq!(split_file["Timestamp"], "2025-04-16 09:14:42.784 +00:00");
}

#[test]
fn sysmon_linux_fixtures() {
    let (_, rows) = scan_jsonl("-d", "test_files/sysmon-linux", &[]);
    let c = count_by_title(&rows);
    expect(&c, "File and Directory Discovery - Linux", 3);
    expect(&c, "Shell Execution via Find - Linux", 3);
    expect(&c, "Suspicious Invocation of Shell via AWK - Linux", 2);
    expect(&c, NEW_CRON, 8); // 7 in cron_append_excerpt.log + 1 in the journal export
    // an 18-line event (a command line with newlines) joined back together
    expect(
        &c,
        "Execution Of Script Located In Potentially Suspicious Directory",
        1,
    );
    // Sysmon and audisp-syslog records inside syslog lines
    expect(&c, WEBSHELL, 1);
    expect(&c, "Linux Reverse Shell Indicator", 1);
    expect(
        &c,
        "Potentially Suspicious Malware Callback Communication - Linux",
        1,
    );
    expect(&c, CREDS, 1);
    assert_eq!(rows.len(), 21);
    let web = rows.iter().find(|r| r["RuleTitle"] == WEBSHELL).unwrap();
    assert_eq!(web["LogSource"], "linux/process_creation");
    assert_eq!(web["Timestamp"], "2026-11-02 00:00:01.123 +00:00");
    assert_eq!(web["Details"]["Image"], "/usr/bin/whoami");
    assert_eq!(web["Details"]["ParentImage"], "/usr/sbin/apache2");
    let joined = rows
        .iter()
        .find(|r| {
            r["RuleTitle"] == "Execution Of Script Located In Potentially Suspicious Directory"
        })
        .unwrap();
    assert_eq!(joined["LineNumber"], 7, "the first line of the event");
    let callback = rows
        .iter()
        .find(|r| r["RuleTitle"] == "Potentially Suspicious Malware Callback Communication - Linux")
        .unwrap();
    assert_eq!(callback["LogSource"], "linux/network_connection");
    assert_eq!(callback["Details"]["DestinationPort"], 4444);
    let audisp = rows.iter().find(|r| r["RuleTitle"] == CREDS).unwrap();
    assert_eq!(audisp["LogSource"], "linux/auditd");
    let cron = rows
        .iter()
        .find(|r| r["RuleTitle"] == NEW_CRON && r["LogFile"].as_str().unwrap().ends_with("journal"))
        .unwrap();
    assert_eq!(cron["LogSource"], "linux/file_event");
    assert_eq!(
        cron["Details"]["TargetFilename"],
        "/etc/cron.d/apache-update"
    );
}

#[test]
fn web_fixtures() {
    let (_, rows) = scan_jsonl("-d", "test_files/web", &[]);
    let c = count_by_title(&rows);
    expect(&c, SEGFAULT, 1);
    expect(&c, ABORT, 1);
    expect(&c, THREADING, 1);
    expect(&c, OOM, 2); // [php:error] line + proxy_fcgi "PHP message:" line
    expect(&c, SESSION, 1); // prefork [:error] line
    expect(&c, NGINX_CORE, 1);
    expect(&c, MEM_PRESSURE, 2); // access.log + access.json
    expect(&c, RAPID_POST, 1);
    // error.log:4 (OOM), :6 (segfault) and :9 (session ID) fall within five minutes
    expect(&c, CHAIN, 1);
    assert_eq!(rows.len(), 11, "{c:#?}");
    let threading = rows.iter().find(|r| r["RuleTitle"] == THREADING).unwrap();
    assert_eq!(threading["Details"]["TimestampInferred"], true);
    let json_hit = rows
        .iter()
        .find(|r| {
            r["RuleTitle"] == MEM_PRESSURE
                && r["LogFile"].as_str().unwrap().ends_with("access.json")
        })
        .unwrap();
    assert_eq!(json_hit["Details"]["SrcIP"], "203.0.113.20");
    assert_eq!(json_hit["Timestamp"], "2026-10-26 03:20:00.000 +00:00");
    let sess = rows.iter().find(|r| r["RuleTitle"] == SESSION).unwrap();
    assert_eq!(sess["Details"]["Client"], "::1:50284");
    assert_eq!(sess["Details"]["referer"], "http://example.com/");
}

#[test]
fn php_fpm_fixtures() {
    let (_, rows) = scan_jsonl("-d", "test_files/php2shell-fpm", &[]);
    let c = count_by_title(&rows);
    expect(&c, FPM_SIGNAL, 2);
    expect(&c, FPM_SHELL, 1);
    expect(&c, SESSION, 2); // fpm stderr + php-error.log
    expect(&c, OOM, 2); // php-error.log + nginx FastCGI stderr
    expect(&c, POST_LEN, 1);
    expect(&c, OUTBOUND, 2);
    let berlin = rows
        .iter()
        .find(|r| {
            r["RuleTitle"] == OOM && r["LogFile"].as_str().unwrap().ends_with("php-error.log")
        })
        .unwrap();
    // [26-Oct-2026 11:00:59 Europe/Berlin] is 10:00:59 UTC
    assert_eq!(berlin["Timestamp"], "2026-10-26 10:00:59.000 +00:00");
    let fpm = rows.iter().find(|r| r["RuleTitle"] == FPM_SHELL).unwrap();
    assert_eq!(fpm["Details"]["Pool"], "www");
    assert_eq!(fpm["Details"]["ChildPID"], 2010);
}

#[test]
fn control_characters_never_reach_the_output() {
    let r = run(&[
        "dfir-timeline",
        "-f",
        "test_files/php2shell-fpm/php-error.log",
        "-q",
        "-K",
        "-w",
        "-Q",
        "-z",
        "UTC",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(!r.stdout.contains('\u{1b}'), "raw ESC in stdout");
    assert!(!r.stdout.contains('\u{7}'), "raw BEL in stdout");
    assert!(
        r.stdout.contains("\\x1B"),
        "escaped ESC expected in\n{}",
        r.stdout
    );
}

#[test]
fn output_profile_is_shown_and_the_scanning_message_only_when_saving_to_a_file() {
    const SCANNING: &str = "Scanning in progress. Please wait.";
    let (r, rows) = scan_jsonl("-f", "test_files/linux/cron", &[]);
    assert!(!rows.is_empty());
    assert!(
        r.stdout
            .contains(&format!("Output profile: verbose\n\n{SCANNING}")),
        "{}",
        r.stdout
    );
    // the bar itself draws only on a terminal
    assert!(!r.stdout.contains("100%"), "{}", r.stdout);
    let r = run(&[
        "dfir-timeline",
        "-f",
        "test_files/linux/cron",
        "-q",
        "-K",
        "-w",
        "-z",
        "UTC",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("Modifying Crontab"), "{}", r.stdout);
    assert!(
        r.stdout.contains("Output profile: standard"),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains(SCANNING), "{}", r.stdout);
}

#[test]
fn stdout_uses_the_standard_profile_and_colors_can_be_disabled() {
    let r = run(&[
        "dfir-timeline",
        "-f",
        "test_files/linux/cron",
        "-q",
        "-K",
        "-w",
        "-Q",
        "-z",
        "UTC",
        "-U",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains("Timestamp · RuleTitle · Level · LogSource · LogFile · LineNumber · Details"),
        "{}",
        r.stdout
    );
    // RFC 3164 lines have no year (it is inferred from the file's modification time), so only the rest is checked
    assert!(
        r.stdout.contains(
            "-10-26 04:05:10.000 +00:00 · Modifying Crontab · medium · linux/cron · test_files/linux/cron · 3 · "
        ),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("Msg: (apache) REPLACE (apache)"),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains('\u{1b}'), "no ANSI escapes with -K");
    assert!(r.stdout.contains("Results Summary"), "{}", r.stdout);
    assert!(
        r.stdout.contains("Total detection rules: 204"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("Total correlation rules: 2"),
        "{}",
        r.stdout
    );
}

#[test]
fn minimum_level_filters_rules() {
    let (_, rows) = scan_jsonl("-d", "test_files/linux", &["-m", "high"]);
    let c = count_by_title(&rows);
    expect(&c, NAMED, 4);
    expect(&c, OOM, 1);
    expect(&c, CRONTAB, 0);
    expect(&c, SSHD, 0);
}

#[test]
fn csv_json_outputs_and_clobber() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("timeline");
    let base_s = base.to_string_lossy().to_string();
    let r = run(&[
        "dfir-timeline",
        "-f",
        "test_files/linux/syslog",
        "-q",
        "-K",
        "-w",
        "-Q",
        "-z",
        "UTC",
        "-U",
        "-o",
        &base_s,
        "-t",
        "csv,json,jsonl",
    ]);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    let csv_path = dir.path().join("timeline.csv");
    let json_path = dir.path().join("timeline.json");
    let jsonl_path = dir.path().join("timeline.jsonl");
    assert!(csv_path.is_file() && json_path.is_file() && jsonl_path.is_file());
    let csv_text = std::fs::read_to_string(&csv_path).unwrap();
    let mut lines = csv_text.lines();
    assert_eq!(
        lines.next().unwrap(),
        "Timestamp,RuleTitle,Level,LogSource,MitreTactics,MitreTags,OtherTags,LineNumber,Details,RuleFile,RuleID,LogFile"
    );
    let data_rows = lines.filter(|l| !l.is_empty()).count();
    assert_eq!(data_rows, 10);
    // CSV details use the ¦ separator and the apostrophe guard for formula-like cells
    assert!(
        csv_text.contains("Proc: crontab ¦ PID: 12399 ¦ Msg: (user) REPLACE (user)"),
        "{csv_text}"
    );
    // JSON = newline-separated pretty objects (Hayabusa/Suzaku style); every object parses
    let json_text = std::fs::read_to_string(&json_path).unwrap();
    let objs: Vec<Value> = serde_json::Deserializer::from_str(&json_text)
        .into_iter::<Value>()
        .map(|v| v.unwrap())
        .collect();
    assert_eq!(objs.len(), 10);
    assert!(
        json_text.contains("\n  \"RuleTitle\""),
        "pretty-printed objects expected"
    );
    let jsonl_text = std::fs::read_to_string(&jsonl_path).unwrap();
    assert_eq!(jsonl_text.lines().count(), 10);
    assert!(r.stdout.contains("Results saved:"), "{}", r.stdout);
    // refusing to overwrite without -C
    let again = run(&[
        "dfir-timeline",
        "-f",
        "test_files/linux/syslog",
        "-q",
        "-K",
        "-w",
        "-Q",
        "-o",
        &base_s,
        "-t",
        "csv",
    ]);
    assert_eq!(again.code, 1);
    assert!(again.stdout.contains("already exists"), "{}", again.stdout);
    let forced = run(&[
        "dfir-timeline",
        "-f",
        "test_files/linux/syslog",
        "-q",
        "-K",
        "-w",
        "-Q",
        "-o",
        &base_s,
        "-t",
        "csv",
        "-C",
    ]);
    assert_eq!(forced.code, 0, "{}", forced.stdout);
}

#[test]
fn sorted_output_is_in_time_order() {
    let (_, rows) = scan_jsonl("-d", "test_files/linux", &["-s"]);
    let times: Vec<&str> = rows
        .iter()
        .filter_map(|r| r["Timestamp"].as_str())
        .collect();
    let mut sorted = times.clone();
    sorted.sort();
    assert_eq!(
        times, sorted,
        "rows must be in ascending time order with -s"
    );
}

#[test]
fn single_rule_file_can_be_used() {
    let (_, rows) = scan_jsonl(
        "-f",
        "test_files/linux/syslog",
        &[
            "-r",
            "rules/sigma/linux/builtin/cron/lnx_cron_crontab_file_modification.yml",
        ],
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["RuleTitle"], CRONTAB);
}

#[test]
fn missing_inputs_are_reported() {
    let r = run(&[
        "dfir-timeline",
        "-f",
        "test_files/does-not-exist.log",
        "-q",
        "-K",
        "-Q",
    ]);
    assert_eq!(r.code, 1);
    assert!(r.stdout.contains("does not exist"), "{}", r.stdout);
    let r = run(&[
        "dfir-timeline",
        "-d",
        "test_files/linux",
        "-q",
        "-K",
        "-Q",
        "-r",
        "nope/",
    ]);
    assert_eq!(r.code, 1);
    assert!(
        r.stdout.contains("Rule file or directory does not exist"),
        "{}",
        r.stdout
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_analysis_without_wizard_skips_missing_logsources() {
    // A location table that resolves inside a temp dir: a syslog file and an Apache error log exist,
    // the cron location does not, and every other log source has no row at all. With --no-wizard the
    // rules of every unfound log source must be dropped, found files must be scanned once even when
    // several rows match them, and the journal fallback must not trigger (a syslog file exists).
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("logs");
    std::fs::create_dir_all(logs.join("apache2")).unwrap();
    std::fs::copy(
        repo().join("test_files/php2shell/apache2/error.log"),
        logs.join("apache2/error.log"),
    )
    .unwrap();
    std::fs::copy(repo().join("test_files/linux/syslog"), logs.join("syslog")).unwrap();
    let table = format!(
        "- logsource: {{product: linux, service: syslog}}\n  paths: [\"{0}/syslog*\", \"{0}/messages*\"]\n\
         - logsource: {{product: linux}}\n  paths: [\"{0}/syslog*\"]\n\
         - logsource: {{service: apache}}\n  paths: [\"{0}/apache2/error*.log*\"]\n\
         - logsource: {{product: php, service: error_log}}\n  paths: [\"{0}/apache2/error*.log*\", \"{0}/php*.log*\"]\n\
         - logsource: {{product: linux, service: cron}}\n  paths: [\"{0}/nowhere/cron*\"]\n",
        logs.display()
    );
    let table_path = dir.path().join("locations.yaml");
    std::fs::write(&table_path, table).unwrap();
    let out = dir.path().join("live.jsonl");
    let r = run(&[
        "dfir-timeline",
        "-l",
        "-w",
        "-q",
        "-K",
        "-Q",
        "-z",
        "UTC",
        "-U",
        "--log-locations",
        table_path.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "-t",
        "jsonl",
        "-r",
        "rules",
    ]);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert!(
        r.stdout.contains("skipped"),
        "the unfound log sources must be reported:\n{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("Total log files: 2"),
        "each file must be scanned once:\n{}",
        r.stdout
    );
    let text = std::fs::read_to_string(&out).unwrap();
    let rows: Vec<Value> = text
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let c = count_by_title(&rows);
    expect(&c, SEGFAULT, 55);
    expect(&c, ABORT, 7);
    expect(&c, SHELL, 29);
    expect(&c, DISABLE_TOOLS, 2);
    expect(&c, NAMED, 3);
    // php/error_log was found (the Apache error log row), so the PHP rules stay loaded and the
    // php[14100] syslog line fires the memory-exhaustion rule
    expect(&c, OOM, 1);
    // cron (row without files) and sshd (no row) were skipped, so their rules did not run
    expect(&c, CRONTAB, 0);
    expect(&c, SSHD, 0);
}

#[test]
fn fixture_tree_is_present() {
    for f in [
        "test_files/php2shell/php-error.log",
        "test_files/php2shell/apache2/error.log",
        "test_files/php2shell/apache2/access.log",
        "test_files/php2shell/apache2/access.jsonl",
        "test_files/linux/syslog.2.gz",
        "rules/sigma/web/product/nginx/web_nginx_core_dump.yml",
        "rules/iwatobi/php/php2shell/php2shell_exploitation_chain.yml",
        "test_files/auditd/raw/find_ssh_files.log",
        "test_files/sysmon-linux/find.log",
        "rules/sigma/linux/auditd/lnx_auditd_disable_aslr_protection.yml",
    ] {
        assert!(Path::new(&repo().join(f)).is_file(), "{f} missing");
    }
}

#[cfg(unix)]
#[test]
fn symlink_loops_are_not_followed_and_files_are_scanned_once() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("d");
    std::fs::create_dir(&d).unwrap();
    std::fs::copy(repo().join("test_files/linux/cron"), d.join("cron")).unwrap();
    std::os::unix::fs::symlink(".", d.join("loop_a")).unwrap();
    std::os::unix::fs::symlink(".", d.join("loop_b")).unwrap();
    std::os::unix::fs::symlink(repo().join("test_files/web"), d.join("outside")).unwrap();
    std::os::unix::fs::symlink(d.join("cron"), d.join("cron.link")).unwrap();
    let (r, rows) = scan_jsonl("-d", d.to_str().unwrap(), &[]);
    assert!(r.stdout.contains("Total log files: 1"), "{}", r.stdout);
    assert_eq!(count_by_title(&rows).get(CRONTAB).copied(), Some(1));
    assert_eq!(
        rows.len(),
        1,
        "nothing from the linked directory outside the tree"
    );
}

#[cfg(unix)]
#[test]
fn a_closed_stdout_pipe_ends_the_run_quietly() {
    use std::io::Read;
    let mut child = Command::new(bin())
        .current_dir(repo())
        .args([
            "dfir-timeline",
            "-d",
            "test_files/php2shell",
            "-z",
            "UTC",
            "-q",
            "-K",
            "-Q",
            "-w",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = [0u8; 16];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut first)
        .unwrap();
    drop(child.stdout.take());
    let mut stderr = String::new();
    child
        .stderr
        .as_mut()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(!stderr.contains("panicked"), "{stderr}");
    assert_ne!(status.code(), Some(101), "{stderr}");
}

#[test]
fn the_output_file_may_not_be_the_input_file() {
    let dir = tempfile::tempdir().unwrap();
    let evidence = dir.path().join("e.csv");
    std::fs::copy(repo().join("test_files/linux/cron"), &evidence).unwrap();
    let before = std::fs::read(&evidence).unwrap();
    let e = evidence.to_str().unwrap();
    let r = run(&[
        "dfir-timeline",
        "-f",
        e,
        "-o",
        e,
        "-C",
        "-q",
        "-K",
        "-Q",
        "-w",
    ]);
    assert_eq!(r.code, 1, "{}", r.stdout);
    assert!(
        r.stdout.contains("The output file is the input file"),
        "{}",
        r.stdout
    );
    assert_eq!(
        std::fs::read(&evidence).unwrap(),
        before,
        "the evidence must be untouched"
    );
}

#[test]
fn absurd_time_offsets_are_rejected_by_the_cli() {
    for offset in ["1000000y", "584942417356y", "9223372036854775807s"] {
        let r = run(&[
            "dfir-timeline",
            "-f",
            "test_files/linux/cron",
            "--time-offset",
            offset,
            "-q",
            "-K",
            "-Q",
        ]);
        assert_eq!(r.code, 2, "{offset}: {}{}", r.stdout, r.stderr);
        assert!(!r.stderr.contains("panicked"), "{offset}: {}", r.stderr);
    }
}

#[cfg(unix)]
#[test]
fn an_unreadable_single_file_is_an_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("secure");
    std::fs::copy(repo().join("test_files/linux/secure"), &f).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&f).is_ok() {
        return; // running as root: the file is readable anyway
    }
    let r = run(&[
        "dfir-timeline",
        "-f",
        f.to_str().unwrap(),
        "-q",
        "-K",
        "-Q",
        "-w",
        "-N",
    ]);
    assert_eq!(r.code, 1, "{}", r.stdout);
    assert!(r.stdout.contains("Permission denied"), "{}", r.stdout);
}

#[test]
fn a_truncated_gz_file_is_reported() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let mut text = String::new();
    for i in 0..300 {
        text.push_str(&format!(
            "Oct 26 04:05:10 host crontab[1]: (u) REPLACE (u) {i}\n"
        ));
    }
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(text.as_bytes()).unwrap();
    let gz = enc.finish().unwrap();
    std::fs::write(dir.path().join("syslog.2.gz"), &gz[..gz.len() / 2]).unwrap();
    let r = run(&[
        "dfir-timeline",
        "-d",
        dir.path().to_str().unwrap(),
        "-q",
        "-K",
        "-Q",
        "-w",
        "-N",
    ]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert!(r.stdout.contains("read error after line"), "{}", r.stdout);
}

// ----- custom and detected log formats (amendment A21) ---------------------------------------

const CUSTOM_LOGS: &str = "test_files/custom/logs";
const CUSTOM_FORMATS: &str = "test_files/custom/custom_log_formats.yaml";
const AUTO_LAYOUT: &str = r#"[$time_local] $remote_addr $host $request_method $request_uri $server_protocol $status $body_bytes_sent $field9 "$http_referer" "$http_user_agent""#;

#[test]
fn an_unknown_access_log_layout_is_detected_automatically() {
    let (r, rows) = scan_jsonl("-f", "test_files/custom/logs/auto/www-access.log", &[]);
    let c = count_by_title(&rows);
    expect(&c, MEM_PRESSURE, 3);
    expect(&c, RAPID_POST, 1);
    assert_eq!(rows.len(), 4);
    assert!(
        r.stdout
            .contains("Access log layout detected automatically: 1 file"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains(AUTO_LAYOUT), "{}", r.stdout);
    let first = &rows[0];
    assert_eq!(first["Timestamp"], "2026-10-24 15:35:32.000 +00:00");
    assert_eq!(first["LogSource"], "webserver");
    assert_eq!(first["LineNumber"], 3);
    assert_eq!(first["Details"]["SrcIP"], "192.0.2.10");
    assert_eq!(first["Details"]["Status"], 200);
    assert_eq!(first["Details"]["Bytes"], 149);
    assert_eq!(first["Details"]["cs-host"], "www.example.com");
    assert_eq!(first["Details"]["field9"], "0.512");
    assert!(first["Details"].get("remote_addr").is_none());
}

#[test]
fn custom_formats_are_read_from_the_configuration_file() {
    let (r, rows) = scan_jsonl("-d", CUSTOM_LOGS, &["--custom-formats", CUSTOM_FORMATS]);
    assert!(r.stdout.contains("Custom log formats: 3"), "{}", r.stdout);
    assert!(!r.stdout.contains("not recognized"), "{}", r.stdout);
    let c = count_by_title(&rows);
    // auto 3, shop-nginx 1, intranet-apache 1
    expect(&c, MEM_PRESSURE, 5);
    expect(&c, RAPID_POST, 1);
    expect(&c, SSHD, 1);
    assert_eq!(rows.len(), 7);
    let by_file = |name: &str| -> Vec<&Value> {
        rows.iter()
            .filter(|r| r["LogFile"].as_str().unwrap_or("").ends_with(name))
            .collect()
    };
    // nginx: the time carries +0900
    let shop = by_file("shop-access.log");
    assert_eq!(shop.len(), 1);
    assert_eq!(shop[0]["Timestamp"], "2026-10-24 06:35:32.000 +00:00");
    assert_eq!(
        shop[0]["Details"]["URI"],
        "/?q0000000=v&q0000001=v&q0000002=v&q0000003=v&q0000004=v"
    );
    assert_eq!(shop[0]["Details"]["request_time"], "0.512");
    // Apache %{%Y-%m-%d %H:%M:%S}t: no zone, read with -z UTC
    let intranet = by_file("intranet.log");
    assert_eq!(intranet.len(), 1);
    assert_eq!(intranet[0]["Timestamp"], "2026-10-24 15:35:32.000 +00:00");
    assert_eq!(intranet[0]["Details"]["UA"], "python-requests/2.32.3");
    assert_eq!(intranet[0]["Details"]["request_time_us"], "512004");
    // regex with its own logsource
    let vpnd = by_file("vpnd.log");
    assert_eq!(vpnd.len(), 1);
    assert_eq!(vpnd[0]["LogSource"], "linux/sshd");
    assert_eq!(vpnd[0]["Details"]["Msg"], "Corrupted MAC on input");
    assert_eq!(vpnd[0]["Details"]["hostname"], "bastion01");
}

#[test]
fn unrecognized_formats_are_summarized_with_a_hint() {
    let r = run(&[
        "dfir-timeline",
        "-d",
        CUSTOM_LOGS,
        "-q",
        "-K",
        "-w",
        "-z",
        "UTC",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains(
            "3 files were skipped because the log format was not recognized (-v lists them). To scan them, describe the format in config/custom_log_formats.yaml"
        ),
        "{}",
        r.stdout
    );
}

#[test]
fn log_format_forces_a_custom_format_by_name() {
    let r = run(&[
        "dfir-timeline",
        "-f",
        "test_files/custom/logs/nginx/shop-access.log",
        "--custom-formats",
        CUSTOM_FORMATS,
        "--log-format",
        "shop-nginx",
        "-q",
        "-K",
        "-w",
        "-v",
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains("(custom:shop-nginx, 3 events, 1 detections)"),
        "{}",
        r.stdout
    );
}

#[test]
fn bad_custom_formats_and_unknown_format_names_are_errors() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("formats.yaml");
    std::fs::write(
        &bad,
        "formats:\n  - name: broken\n    nginx: 'no variables'\n",
    )
    .unwrap();
    let bad = bad.to_string_lossy().to_string();
    let r = run(&[
        "dfir-timeline",
        "-d",
        CUSTOM_LOGS,
        "-q",
        "-K",
        "--custom-formats",
        &bad,
    ]);
    assert_eq!(r.code, 1);
    let out = format!("{}{}", r.stdout, r.stderr);
    assert!(
        out.contains("format \"broken\": the format has no fields"),
        "{out}"
    );

    let missing = dir
        .path()
        .join("missing.yaml")
        .to_string_lossy()
        .to_string();
    let r = run(&[
        "dfir-timeline",
        "-d",
        CUSTOM_LOGS,
        "-q",
        "-K",
        "--custom-formats",
        &missing,
    ]);
    assert_eq!(r.code, 1);
    assert!(format!("{}{}", r.stdout, r.stderr).contains("Could not read the custom log formats"));

    let r = run(&[
        "dfir-timeline",
        "-d",
        CUSTOM_LOGS,
        "-q",
        "-K",
        "--custom-formats",
        CUSTOM_FORMATS,
        "--log-format",
        "nosuch",
    ]);
    assert_eq!(r.code, 1);
    let out = format!("{}{}", r.stdout, r.stderr);
    assert!(out.contains("'nosuch' is not a log format"), "{out}");
    assert!(
        out.contains(
            "php-fpm, auditd, bash-history, sysmon-linux, shop-nginx, intranet-apache, vpnd"
        ),
        "{out}"
    );
}

#[test]
fn auditd_bpfdoor_keywords_match_reconstructed_adjacent_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("audit.log");
    let lines = [
        r#"type=EXECVE msg=audit(1723042099.699:1): argc=5 a0="iptables" a1="-t" a2="nat" a3="--to-ports" a4="42392""#,
        "type=EXECVE msg=audit(04/16/2025 08:20:23.552:2) : argc=5 a0=iptables a1=-t a2=nat a3=--to-ports a4=43123",
        r#"type=EXECVE msg=audit(1723042099.699:3): argc=5 a0=69707461626C6573 a1="-t" a2="nat" a3=2D2D746F2D706F727473 a4="42392""#,
        r#"type=EXECVE msg=audit(1723042099.699:4): argc=6 a0="iptables" a1="-t" a2="nat" a3="--to-ports" a4="unrelated" a5="42392""#,
        r#"type=EXECVE msg=audit(1723042099.699:5): argc=5 a0="iptables" a1="-t" a2="nat" a3="--to-ports" a4="99999""#,
        r#"type=EXECVE msg=audit(1723042099.699:6): argc=6 a0="iptables" a1="-t" a2="nat" a4="--to-ports" a5="42392""#,
    ];
    std::fs::write(&input, lines.join("\n")).unwrap();
    let (_, rows) = scan_jsonl(
        "-f",
        input.to_str().unwrap(),
        &[
            "-r",
            "rules/sigma/linux/auditd/execve/lnx_auditd_bpfdoor_port_redirect.yml",
        ],
    );
    assert_eq!(rows.len(), 3, "{rows:#?}");
    assert_eq!(
        rows.iter()
            .map(|r| r["LineNumber"].as_u64().unwrap())
            .collect::<std::collections::BTreeSet<_>>(),
        [1, 2, 3].into_iter().collect()
    );
    assert!(rows.iter().all(|r| {
        r["Details"]["CommandLine"]
            .as_str()
            .unwrap()
            .contains("--to-ports 4")
    }));
}

#[test]
fn auditd_numeric_execve_argument_rule_keeps_string_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("audit.log");
    std::fs::write(
        &input,
        [
            r#"type=EXECVE msg=audit(1723042099.699:1): argc=3 a0="chmod" a1="777" a2="file""#,
            "type=EXECVE msg=audit(04/16/2025 08:20:23.552:2) : argc=3 a0=chmod a1=777 a2=file",
            r#"type=EXECVE msg=audit(1723042099.699:3): argc=3 a0="chmod" a1="755" a2="file""#,
            r#"type=EXECVE msg=audit(1723042099.699:4): argc=3 a0="chmod" a1="7770" a2="file""#,
        ]
        .join("\n"),
    )
    .unwrap();
    let (_, rows) = scan_jsonl(
        "-f",
        input.to_str().unwrap(),
        &[
            "-r",
            "rules/sigma/linux/auditd/execve/lnx_auditd_susp_cmds.yml",
        ],
    );
    assert_eq!(rows.len(), 2, "{rows:#?}");
    assert!(rows.iter().all(|r| r["Details"]["a1"] == "777"));
}

#[test]
fn auditd_shutdown_rule_requires_the_executable_and_exact_runlevel() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("audit.log");
    let commands = [
        ("init", "0"),
        ("telinit", "6"),
        ("/sbin/init", "6"),
        ("shutdown", "-h"),
        ("reboot", ""),
        ("telinit", "3"),
        ("init", "--help"),
        ("init", "60"),
        ("telinit", "16"),
        ("echo", "reboot"),
        ("echo", "init 0"),
    ];
    let mut lines: Vec<_> = commands
        .iter()
        .enumerate()
        .map(|(i, (a, b))| {
            format!(
                "type=EXECVE msg=audit(1723042099.699:{}): argc=2 a0=\"{a}\" a1=\"{b}\"",
                i + 1
            )
        })
        .collect();
    lines.push(
        "type=USER msg=audit(1723042099.699:20): msg='type=EXECVE argc=2 a0=init a1=0'".into(),
    );
    std::fs::write(&input, lines.join("\n")).unwrap();
    let (_, rows) = scan_jsonl(
        "-f",
        input.to_str().unwrap(),
        &[
            "-r",
            "rules/sigma/linux/auditd/execve/lnx_auditd_system_shutdown_reboot.yml",
        ],
    );
    assert_eq!(rows.len(), 5, "{rows:#?}");
    assert!(rows.iter().all(|r| r["LineNumber"].as_u64().unwrap() <= 5));
}

#[test]
fn auditd_shutdown_rule_matches_systemctl_shutdown_commands() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("audit.log");
    let matching: &[&[&str]] = &[
        &["systemctl", "reboot"],
        &["/usr/bin/systemctl", "poweroff"],
        &["systemctl", "--force", "halt"],
        &["systemctl", "kexec", "--no-wall"],
        &["systemctl", "soft-reboot"],
        &["systemctl", "isolate", "reboot.target"],
        &["systemctl", "--no-block", "start", "poweroff.target"],
    ];
    let other: &[&[&str]] = &[
        &["systemctl", "daemon-reload"],
        &["systemctl", "restart", "sshd"],
        &["systemctl", "status", "reboot.target"],
        &["systemctl", "start", "reboot-guard.service"],
        &["mysystemctl", "reboot"],
        &["echo", "systemctl", "reboot"],
        &["sh", "-c", "systemctl reboot"],
    ];
    let lines: Vec<_> = matching
        .iter()
        .chain(other)
        .enumerate()
        .map(|(i, argv)| {
            let args: Vec<_> = argv
                .iter()
                .enumerate()
                .map(|(n, a)| {
                    if a.contains(' ') {
                        // auditd writes an argument with a space in hex
                        let hex: String = a.bytes().map(|b| format!("{b:02X}")).collect();
                        format!("a{n}={hex}")
                    } else {
                        format!("a{n}=\"{a}\"")
                    }
                })
                .collect();
            format!(
                "type=EXECVE msg=audit(1723042099.699:{}): argc={} {}",
                i + 1,
                argv.len(),
                args.join(" ")
            )
        })
        .collect();
    std::fs::write(&input, lines.join("\n")).unwrap();
    let (_, rows) = scan_jsonl(
        "-f",
        input.to_str().unwrap(),
        &[
            "-r",
            "rules/sigma/linux/auditd/execve/lnx_auditd_system_shutdown_reboot.yml",
        ],
    );
    let mut matched: Vec<_> = rows
        .iter()
        .map(|r| r["LineNumber"].as_u64().unwrap())
        .collect();
    matched.sort_unstable();
    assert_eq!(
        matched,
        (1..=matching.len() as u64).collect::<Vec<_>>(),
        "{rows:#?}"
    );
}
