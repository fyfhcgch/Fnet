//! WebUI HTTP API contract tests built on the public axum router.

mod common;

use axum::http::StatusCode;
use base64::Engine;
use common::*;
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use fnet_web::{build_router, compare_csv, compare_html, compare_markdown};
use serde_json::json;
use std::io::Write;

const SAMPLE_LOG: &str = concat!(
    "Jan  2 03:04:05 host sshd[123]: Failed password for root from 10.0.0.7 port 22 ssh2\n",
    "Jan  2 03:04:06 host sshd[123]: Accepted password for admin from 10.0.0.8 port 22 ssh2\n",
    "Jan  2 03:04:07 host app[9]: INFO user=alice flag{web_api_test} password=secret\n",
);

#[tokio::test]
async fn history_list_detail_and_delete_contract() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let log = write_log(dir.path(), "hist.log", "2026-01-02T03:04:05Z info hello\n");
    let job_id = analyze(&router, &log, &["checkBox_61"]).await;

    let (status, body) = get_json(&router, "/api/history").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    let jobs = body["jobs"].as_array().unwrap();
    let entry = jobs
        .iter()
        .find(|item| item["id"] == job_id)
        .unwrap_or_else(|| panic!("job {job_id} missing from history: {body}"));
    assert_eq!(entry["status"], "done");
    assert_eq!(entry["pcap_name"], "hist.log");
    assert_eq!(entry["kind"], "log");
    assert_eq!(entry["features"], json!(["checkBox_61"]));
    assert!(entry["created"].is_string());

    let (status, detail) = get_json(&router, &format!("/api/history/{job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["ok"], true);
    assert_eq!(detail["job"]["id"], job_id);
    assert_eq!(detail["report_truncated"], false);
    let report = detail["report"].as_str().unwrap_or("");
    assert!(report.contains("日志文件"), "{report}");
    assert!(detail["artifacts"].is_array());

    let (status, body) = get_json(&router, "/api/history/not-hex").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "未找到");
    let (status, body) = get_json(&router, "/api/history/0123456789abcdef").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务历史不存在");

    let (status, body) = post_json(
        &router,
        &format!("/api/history/{job_id}/delete"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["text"], "历史任务已删除");

    let (_, body) = get_json(&router, "/api/history").await;
    assert!(body["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["id"] != job_id));
    let (status, body) = get_json(&router, &format!("/api/history/{job_id}")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务历史不存在");

    let (status, body) = post_json(
        &router,
        &format!("/api/history/{job_id}/delete"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], false);
    assert_eq!(body["text"], "任务不存在");

    let (status, body) = post_json(&router, "/api/history/not-hex/delete", json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "未找到");
}

#[tokio::test]
async fn findings_csv_filters_annotations_and_job_errors() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let log = write_log(dir.path(), "findings.log", SAMPLE_LOG);
    let job_id = analyze(
        &router,
        &log,
        &["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64"],
    )
    .await;

    let (status, body) = get_json(&router, &format!("/api/findings?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["job"], job_id);
    assert_eq!(body["derived"], false);
    let findings = body["findings"].as_array().unwrap();
    let total = body["total"].as_u64().unwrap();
    let count = body["count"].as_u64().unwrap();
    assert!(total >= 1 && count >= 1);
    assert_eq!(findings.len() as u64, count);
    assert!(body["truncated"].is_boolean());
    assert!(body["kinds"].is_object());
    for item in findings {
        for key in ["seq", "kind", "level", "summary", "detail", "feature", "checkbox"] {
            assert!(item.get(key).is_some(), "finding missing {key}: {item}");
        }
    }

    let (_, filtered) = get_json(&router, &format!("/api/findings?job={job_id}&level=good")).await;
    let good = filtered["findings"].as_array().unwrap();
    assert!(!good.is_empty(), "{filtered}");
    assert!(good.iter().all(|item| item["level"] == "good"), "{filtered}");

    let (_, by_kind) = get_json(&router, &format!("/api/findings?job={job_id}&kind=flag")).await;
    let flags = by_kind["findings"].as_array().unwrap();
    assert!(!flags.is_empty(), "{by_kind}");
    assert!(flags.iter().all(|item| item["kind"] == "flag"), "{by_kind}");
    assert!(flags
        .iter()
        .any(|item| item["summary"].as_str().unwrap_or("").contains("flag{web_api_test}")));

    let (_, by_query) =
        get_json(&router, &format!("/api/findings?job={job_id}&q=web_api_test")).await;
    assert!(by_query["count"].as_u64().unwrap() >= 1, "{by_query}");

    let (_, limited) = get_json(&router, &format!("/api/findings?job={job_id}&limit=1")).await;
    assert_eq!(limited["findings"].as_array().unwrap().len(), 1);
    assert_eq!(
        limited["truncated"],
        json!(limited["count"].as_u64().unwrap() > 1)
    );

    let (status, headers, bytes) = get(&router, &format!("/api/findings?job={job_id}&format=csv")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(header(&headers, "content-type").contains("text/csv"));
    let disposition = header(&headers, "content-disposition");
    let short = &job_id[..8];
    assert!(
        disposition.contains(&format!("fnet-findings-{short}.csv")),
        "{disposition}"
    );
    let csv = String::from_utf8(bytes).unwrap();
    assert!(csv.starts_with("类别,级别,帧,时间,功能,摘要,详情\r\n"), "{csv}");
    assert!(csv.lines().count() >= 2, "{csv}");

    // Annotations: set, read through findings/annotations, clear, validate.
    let (status, body) = post_json(
        &router,
        "/api/annotations",
        json!({"job": job_id, "seq": 1, "status": "confirmed", "note": "reviewed"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["text"], "已保存结果 #1 的标注");
    assert_eq!(body["annotations"]["1"]["status"], "confirmed");

    let (_, annotated) = get_json(&router, &format!("/api/findings?job={job_id}")).await;
    let first = &annotated["findings"][0];
    assert_eq!(first["annotation"]["status"], "confirmed", "{first}");
    assert_eq!(first["annotation"]["note"], "reviewed");

    let (status, info) = get_json(&router, &format!("/api/annotations?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["ok"], true);
    assert_eq!(info["annotations"]["1"]["status"], "confirmed");

    let (status, body) = post_json(
        &router,
        "/api/annotations",
        json!({"job": job_id, "seq": 1, "status": "", "note": ""}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["text"], "已清除结果 #1 的标注");
    assert!(body["annotations"].as_object().unwrap().is_empty());

    let (status, body) = post_json(
        &router,
        "/api/annotations",
        json!({"job": job_id, "seq": 1, "status": "bogus"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("status 仅支持 confirmed / false_positive / starred"));
    let (status, body) = post_json(
        &router,
        "/api/annotations",
        json!({"job": job_id, "seq": "abc"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "seq 必须是正整数");
    let (status, body) = post_json(
        &router,
        "/api/annotations",
        json!({"job": "0123456789abcdef", "seq": 1, "status": "confirmed"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");

    let (status, body) = get_json(&router, "/api/annotations").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");
    let (status, body) = get_json(&router, "/api/findings?job=0123456789abcdef").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");
    let (status, body) =
        get_json(&router, "/api/findings?job=0123456789abcdef&format=csv").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");

    // Hex job-id validation and unknown job responses.
    let (status, body) = get_json(&router, "/api/jobs/not-hex").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "未找到");
    let (status, body) = get_json(&router, "/api/jobs/0123456789abcdef").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");
    for action in ["cancel", "pause", "resume"] {
        let (status, body) =
            post_json(&router, &format!("/api/jobs/not-hex/{action}"), json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{action}: {body}");
        assert_eq!(body["error"], "未找到");
    }
    let (status, body) = post_json(&router, "/api/jobs/0123456789abcdef/cancel", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], false);
    let (status, body) = post_json(&router, "/api/jobs/0123456789abcdef/pause", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], false);
    assert_eq!(body["text"], "任务未在运行");
    let (status, body) = post_json(&router, "/api/jobs/0123456789abcdef/resume", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "任务不可恢复");

    let (status, log_body) = get_json(&router, &format!("/api/log?job={job_id}&cursor=0")).await;
    assert_eq!(status, StatusCode::OK, "{log_body}");
    assert_eq!(log_body["ok"], true);
    assert_eq!(log_body["job"]["id"], job_id);
    assert!(log_body["logs"].is_array());
    assert!(log_body["cursor"].is_u64());
    let (status, tail) = get_json(&router, "/api/log?limit=10").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tail["ok"], true);
    assert!(tail["logs"].is_array());

    let (_, jobs) = get_json(&router, "/api/jobs").await;
    assert_eq!(jobs["ok"], true);
    assert!(jobs["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == job_id));
}

#[tokio::test]
async fn batch_annotations_contract() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let log = write_log(
        dir.path(),
        "batch-annotations.log",
        concat!(
            "Jan  2 03:04:05 host sshd[123]: Failed password for root from 10.0.0.7 port 22 ssh2\n",
            "Jan  2 03:04:06 host sshd[123]: Accepted password for admin from 10.0.0.8 port 22 ssh2\n",
            "Jan  2 03:04:07 host app[9]: INFO user=alice flag{batch_one} password=secret\n",
            "Jan  2 03:04:08 host app[9]: INFO user=bob flag{batch_two} token=abc123\n",
            "Jan  2 03:04:09 host app[9]: ERROR user=carol flag{batch_three} password=hunter2\n",
        ),
    );
    let job_id = analyze(
        &router,
        &log,
        &["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64"],
    )
    .await;

    let (status, body) = get_json(&router, &format!("/api/findings?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seqs: Vec<i64> = body["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["seq"].as_i64())
        .collect();
    assert!(seqs.len() >= 3, "expected at least 3 findings, got {seqs:?}: {body}");
    let (seq_a, seq_b, seq_c) = (seqs[0], seqs[1], seqs[2]);
    let key_a = seq_a.to_string();
    let key_b = seq_b.to_string();
    let key_c = seq_c.to_string();
    let annotations_path = dir
        .path()
        .join("cache")
        .join("jobs")
        .join(&job_id)
        .join("annotations.json");

    // Warm the report cache before any annotation exists.
    let (status, headers, bytes) =
        get(&router, &format!("/api/report?job={job_id}&format=md")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(header(&headers, "content-type").contains("text/markdown"));
    let before_report = String::from_utf8(bytes).unwrap();
    assert!(!before_report.contains("批量复核"), "{before_report}");

    // Malformed JSON body.
    let (status, body) = post_raw(
        &router,
        "/api/annotations/batch",
        Some("application/json"),
        b"{not json".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["error"].as_str().unwrap_or("").contains("JSON 解析失败"),
        "{body}"
    );

    // Unknown / missing / empty job -> 404.
    for payload in [
        json!({"job": "0123456789abcdef", "seqs": [seq_a], "status": "confirmed"}),
        json!({"seqs": [seq_a], "status": "confirmed"}),
        json!({"job": "", "seqs": [seq_a], "status": "confirmed"}),
    ] {
        let (status, body) = post_json(&router, "/api/annotations/batch", payload.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{payload}: {body}");
        assert_eq!(body["error"], "任务不存在");
    }

    // Invalid seqs / status -> 400 and nothing written.
    for payload in [
        json!({"job": job_id, "status": "confirmed"}),
        json!({"job": job_id, "seqs": "1", "status": "confirmed"}),
        json!({"job": job_id, "seqs": [], "status": "confirmed"}),
    ] {
        let (status, body) = post_json(&router, "/api/annotations/batch", payload.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}: {body}");
        assert!(
            body["error"].as_str().unwrap_or("").contains("seqs"),
            "{payload}: {body}"
        );
    }
    let too_many: Vec<i64> = (1..=1001).collect();
    let (status, body) = post_json(
        &router,
        "/api/annotations/batch",
        json!({"job": job_id, "seqs": too_many, "status": "confirmed"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"].as_str().unwrap_or("").contains("1000"),
        "{body}"
    );
    for bad_seq in [json!(0), json!(-1), json!("abc"), json!(1.5), json!(true), json!(null)] {
        let (status, body) = post_json(
            &router,
            "/api/annotations/batch",
            json!({"job": job_id, "seqs": [bad_seq], "status": "confirmed"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_seq}: {body}");
        assert_eq!(body["error"], "seq 必须是正整数", "{bad_seq}: {body}");
    }
    let (status, body) = post_json(
        &router,
        "/api/annotations/batch",
        json!({"job": job_id, "seqs": [seq_a], "status": "bogus"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        body["error"],
        "status 仅支持 confirmed / false_positive / starred"
    );
    let missing_seq = seqs.iter().max().copied().unwrap_or(1) + 100;
    let (status, body) = post_json(
        &router,
        "/api/annotations/batch",
        json!({"job": job_id, "seqs": [seq_a, missing_seq], "status": "confirmed"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], format!("结果 #{missing_seq} 不存在"));
    assert!(
        !annotations_path.exists(),
        "invalid batch requests must not create annotations.json"
    );

    // Batch set with note.
    let (status, body) = post_json(
        &router,
        "/api/annotations/batch",
        json!({"job": job_id, "seqs": [seq_a, seq_b], "status": "confirmed", "note": "批量复核"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["job"], job_id);
    assert_eq!(body["count"], 2);
    assert_eq!(body["updated"], json!([seq_a, seq_b]));
    assert_eq!(body["text"], "已保存 2 条结果的标注");
    for key in [&key_a, &key_b] {
        assert_eq!(body["annotations"][key]["status"], "confirmed", "{body}");
        assert_eq!(body["annotations"][key]["note"], "批量复核", "{body}");
        assert!(body["annotations"][key]["updated"].is_string(), "{body}");
    }
    assert!(
        annotations_path.is_file(),
        "annotations.json should be persisted"
    );
    let persisted: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&annotations_path).unwrap()).unwrap();
    assert_eq!(persisted[&key_a]["status"], "confirmed");
    assert_eq!(persisted[&key_b]["note"], "批量复核");

    // GET /api/annotations and GET /api/findings merge.
    let (status, info) = get_json(&router, &format!("/api/annotations?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["annotations"][&key_a]["status"], "confirmed");
    assert_eq!(info["annotations"][&key_b]["note"], "批量复核");
    let (_, findings) = get_json(&router, &format!("/api/findings?job={job_id}")).await;
    let items = findings["findings"].as_array().unwrap();
    let find = |seq: i64| {
        items
            .iter()
            .find(|item| item["seq"].as_i64() == Some(seq))
            .unwrap_or_else(|| panic!("missing finding {seq}: {findings}"))
    };
    assert_eq!(find(seq_a)["annotation"]["status"], "confirmed");
    assert_eq!(find(seq_a)["annotation"]["note"], "批量复核");
    assert_eq!(find(seq_b)["annotation"]["status"], "confirmed");
    assert!(find(seq_c).get("annotation").is_none(), "{:?}", find(seq_c));

    // Report refresh (cache invalidated) and report files updated.
    let (status, _, bytes) = get(&router, &format!("/api/report?job={job_id}&format=md")).await;
    assert_eq!(status, StatusCode::OK);
    let markdown = String::from_utf8(bytes).unwrap();
    assert!(markdown.contains("| 标注 |"), "{markdown}");
    assert!(markdown.contains("已确认 · 批量复核"), "{markdown}");
    let (status, _, bytes) = get(&router, &format!("/api/report?job={job_id}&format=html")).await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(bytes).unwrap();
    assert!(html.contains("批量复核") && html.contains("已确认"), "{html}");
    let (status, _, bytes) =
        get(&router, &format!("/api/download?job={job_id}&path=report.txt")).await;
    assert_eq!(status, StatusCode::OK);
    let report_txt = String::from_utf8(bytes).unwrap();
    assert!(
        report_txt.contains("人工标注")
            && report_txt.contains(&format!("#{seq_a}"))
            && report_txt.contains("已确认 · 批量复核"),
        "{report_txt}"
    );

    // A single annotation note is preserved for untouched seqs, while a batch
    // without note applies the empty-note semantics of the single API.
    let (status, body) = post_json(
        &router,
        "/api/annotations",
        json!({"job": job_id, "seq": seq_a, "status": "starred", "note": "保留备注A"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = post_json(
        &router,
        "/api/annotations/batch",
        json!({"job": job_id, "seqs": [seq_b], "status": "false_positive"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["annotations"][&key_b]["status"], "false_positive");
    assert_eq!(body["annotations"][&key_b]["note"], "");
    assert_eq!(body["annotations"][&key_a]["status"], "starred");
    assert_eq!(body["annotations"][&key_a]["note"], "保留备注A");

    // Empty status with a note keeps a note-only annotation.
    let (status, body) = post_json(
        &router,
        "/api/annotations/batch",
        json!({"job": job_id, "seqs": [seq_c], "status": "", "note": "仅备注"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["text"], "已保存 1 条结果的标注");
    assert_eq!(body["annotations"][&key_c]["status"], "");
    assert_eq!(body["annotations"][&key_c]["note"], "仅备注");
    let (_, findings) = get_json(&router, &format!("/api/findings?job={job_id}")).await;
    let item_c = findings["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["seq"].as_i64() == Some(seq_c))
        .unwrap();
    assert_eq!(item_c["annotation"]["status"], "");
    assert_eq!(item_c["annotation"]["note"], "仅备注");

    // Clear selected seqs; unrelated annotations stay.
    let (status, body) = post_json(
        &router,
        "/api/annotations/batch",
        json!({"job": job_id, "seqs": [seq_b, seq_c], "status": ""}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["count"], 2);
    assert_eq!(body["updated"], json!([seq_b, seq_c]));
    assert_eq!(body["text"], "已清除 2 条结果的标注");
    assert!(body["annotations"].get(&key_b).is_none(), "{body}");
    assert!(body["annotations"].get(&key_c).is_none(), "{body}");
    assert_eq!(body["annotations"][&key_a]["note"], "保留备注A");
    let (_, findings) = get_json(&router, &format!("/api/findings?job={job_id}")).await;
    let items = findings["findings"].as_array().unwrap();
    assert!(items
        .iter()
        .find(|item| item["seq"].as_i64() == Some(seq_b))
        .unwrap()
        .get("annotation")
        .is_none());
    assert!(items
        .iter()
        .find(|item| item["seq"].as_i64() == Some(seq_c))
        .unwrap()
        .get("annotation")
        .is_none());
    assert_eq!(
        items
            .iter()
            .find(|item| item["seq"].as_i64() == Some(seq_a))
            .unwrap()["annotation"]["note"],
        "保留备注A"
    );
    let persisted: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&annotations_path).unwrap()).unwrap();
    let map = persisted.as_object().unwrap();
    assert!(!map.contains_key(&key_b));
    assert!(!map.contains_key(&key_c));
    assert_eq!(map[&key_a]["note"], "保留备注A");

    // Duplicate seqs are collapsed in the response.
    let (status, body) = post_json(
        &router,
        "/api/annotations/batch",
        json!({"job": job_id, "seqs": [seq_a, seq_a], "status": "confirmed"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], 1);
    assert_eq!(body["updated"], json!([seq_a]));
    assert_eq!(body["annotations"][&key_a]["note"], "");
}

#[tokio::test]
async fn batch_annotations_concurrent_writes_are_serialized() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let mut text = String::new();
    for index in 0..10 {
        text.push_str(&format!(
            "Jan  2 03:04:{index:02} host app[9]: INFO user=u{index} flag{{batch_concurrent_{index}}} password=p{index}\n"
        ));
    }
    let log = write_log(dir.path(), "batch-concurrent.log", &text);
    let job_id = analyze(&router, &log, &["checkBox_64"]).await;
    let (status, body) = get_json(&router, &format!("/api/findings?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seqs: Vec<i64> = body["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["seq"].as_i64())
        .take(8)
        .collect();
    assert!(seqs.len() >= 6, "expected at least 6 findings, got {seqs:?}: {body}");
    let mut handles = Vec::new();
    for seq in &seqs {
        let router = router.clone();
        let job_id = job_id.clone();
        let seq = *seq;
        handles.push(tokio::spawn(async move {
            post_json(
                &router,
                "/api/annotations/batch",
                json!({"job": job_id, "seqs": [seq], "status": "starred", "note": format!("并发-{seq}")}),
            )
            .await
        }));
    }
    for handle in handles {
        let (status, body) = handle.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, info) = get_json(&router, &format!("/api/annotations?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{info}");
    let annotations = info["annotations"].as_object().unwrap();
    assert_eq!(annotations.len(), seqs.len(), "{info}");
    for seq in &seqs {
        let key = seq.to_string();
        assert_eq!(annotations[&key]["status"], "starred", "{info}");
        assert_eq!(annotations[&key]["note"], format!("并发-{seq}"), "{info}");
    }
}

#[tokio::test]
async fn report_html_sections_inline_and_download_paths() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let log = write_log(dir.path(), "report.log", SAMPLE_LOG);
    let job_id = analyze(&router, &log, &["checkBox_61"]).await;
    let short = &job_id[..8];

    let (status, headers, bytes) = get(&router, &format!("/api/report?job={job_id}&format=html")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(header(&headers, "content-type").contains("text/html"));
    assert!(header(&headers, "content-security-policy").contains("default-src 'none'"));
    let disposition = header(&headers, "content-disposition");
    assert!(disposition.starts_with("attachment;"), "{disposition}");
    assert!(disposition.contains(&format!("fnet-report-{short}.html")));
    let html = String::from_utf8(bytes).unwrap();
    assert!(html.contains("<!doctype html>"), "{html}");
    assert!(html.contains("Fnet 分析报告"));

    let (status, headers, _) = get(
        &router,
        &format!("/api/report?job={job_id}&format=html&inline=1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(header(&headers, "content-disposition").starts_with("inline;"));

    let (status, headers, bytes) = get(
        &router,
        &format!("/api/report?job={job_id}&format=md&sections=summary"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(header(&headers, "content-type").contains("text/markdown"));
    let markdown = String::from_utf8(bytes).unwrap();
    assert!(markdown.contains("# Fnet 分析报告"));
    assert!(markdown.contains("## 概要"), "{markdown}");
    assert!(!markdown.contains("## 完整日志"), "{markdown}");

    let (status, body) = get_json(&router, "/api/report?job=0123456789abcdef&format=md").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");

    let (status, headers, bytes) = get(&router, &format!("/api/download?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "application/octet-stream");
    assert!(bytes.starts_with(b"PK\x03\x04"), "zip magic missing");

    let (status, headers, bytes) =
        get(&router, &format!("/api/download?job={job_id}&path=report.txt")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(header(&headers, "content-disposition").starts_with("attachment;"));
    assert!(!bytes.is_empty());

    for path in ["../../etc/passwd", "missing.txt", "../job.json"] {
        let (status, body) =
            get_json(&router, &format!("/api/download?job={job_id}&path={path}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "path={path}: {body}");
        assert_eq!(body["error"], "文件不存在", "path={path}");
    }
    let (status, body) = get_json(&router, "/api/download?job=not-hex").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");
    let (status, body) = get_json(&router, "/api/download?job=0123456789abcdef").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");
}

#[tokio::test]
async fn security_headers_and_cache_policy_on_static_api_reports_and_downloads() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let log = write_log(dir.path(), "headers.log", SAMPLE_LOG);
    let job_id = analyze(&router, &log, &["checkBox_61"]).await;

    let (status, headers, _) = get_no_token(&router, "/api/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = get_no_token(&router, "/api/meta").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    assert!(header(&headers, "content-type").contains("application/json"));

    let (status, headers, _) = get(&router, "/api/meta").await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = get(&router, "/api/findings?job=0123456789abcdef").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = get(&router, &format!("/api/findings?job={job_id}&format=csv")).await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    assert!(header(&headers, "content-type").contains("text/csv"));
    assert!(header(&headers, "content-disposition").starts_with("attachment;"));

    let (status, headers, _) =
        get(&router, &format!("/api/report?job={job_id}&format=html")).await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    assert!(header(&headers, "content-type").contains("text/html"));
    assert!(header(&headers, "content-disposition").starts_with("attachment;"));
    let csp = header(&headers, "content-security-policy");
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");

    let (status, headers, _) = get(
        &router,
        &format!("/api/report?job={job_id}&format=html&inline=1"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    assert!(header(&headers, "content-disposition").starts_with("inline;"));

    let (status, headers, _) =
        get(&router, &format!("/api/report?job={job_id}&format=md")).await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    assert!(header(&headers, "content-type").contains("text/markdown"));

    let (status, headers, _) = get(&router, &format!("/api/download?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    assert_eq!(header(&headers, "content-type"), "application/octet-stream");
    assert!(header(&headers, "content-disposition").starts_with("attachment;"));

    let (status, headers, _) =
        get(&router, &format!("/api/download?job={job_id}&path=report.txt")).await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, _) = get_no_token(&router, &format!("/api/download?job={job_id}")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_security_headers(&headers);
    assert_no_store(&headers);

    let (status, headers, bytes) = get_no_token(&router, "/").await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    let csp = header(&headers, "content-security-policy");
    assert!(csp.contains("script-src 'self' 'nonce-"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(String::from_utf8_lossy(&bytes).contains(TOKEN));

    let (status, headers, _) = get_no_token(&router, "/static/app.js").await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_eq!(header(&headers, "cache-control"), "no-cache");
    let etag = header(&headers, "etag").to_string();
    assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
    let (status, headers, bytes) = send(
        &router,
        "GET",
        "/static/app.js",
        None,
        &[("If-None-Match", &etag)],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(bytes.is_empty());
    assert_eq!(header(&headers, "etag"), etag);
    assert_eq!(header(&headers, "cache-control"), "no-cache");
    assert_security_headers(&headers);

    let (status, headers, _) = get_no_token(&router, "/favicon.ico").await;
    assert_eq!(status, StatusCode::OK);
    assert_security_headers(&headers);
    assert_eq!(header(&headers, "cache-control"), "no-cache");
    assert!(header(&headers, "etag").starts_with('"'));
}

#[tokio::test]
async fn compare_export_csv_html_headers_and_errors_contract() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let base_log = write_log(
        dir.path(),
        "compare_base.log",
        concat!(
            "2026-01-02T03:04:05Z info user=alice flag{common_flag} msg=\"<script>alert('base')</script>, keep\"\n",
            "2026-01-02T03:04:06Z warn user=alice flag{removed_flag} msg=gone\n",
        ),
    );
    let target_log = write_log(
        dir.path(),
        "compare_target.log",
        concat!(
            "2026-01-02T03:04:05Z info user=alice flag{common_flag} msg=\"<script>alert('base')</script>, keep\"\n",
            "2026-01-02T03:04:07Z error user=bob flag{added_flag} msg=\"<img src=x onerror=alert(1)>, new\"\n",
        ),
    );
    let features = ["checkBox_61", "checkBox_64"];
    let base_id = analyze(&router, &base_log, &features).await;
    let target_id = analyze(&router, &target_log, &features).await;

    // Default JSON contract stays unchanged, and format=json matches it.
    let (status, default_body) =
        get_json(&router, &format!("/api/compare?base={base_id}&target={target_id}")).await;
    assert_eq!(status, StatusCode::OK, "{default_body}");
    assert_eq!(default_body["ok"], true);
    assert_eq!(default_body["base"], base_id);
    assert_eq!(default_body["target"], target_id);
    assert_eq!(default_body["base_name"], "compare_base.log");
    assert_eq!(default_body["target_name"], "compare_target.log");
    for key in ["added", "removed", "common"] {
        assert!(default_body[key].is_array(), "{default_body}");
    }
    assert!(default_body["counts"]["added"].as_u64().unwrap() >= 1);
    assert!(default_body["counts"]["removed"].as_u64().unwrap() >= 1);
    assert!(default_body["counts"]["common"].as_u64().unwrap() >= 1);
    assert!(default_body["kinds"].is_object());
    assert_eq!(default_body["truncated"], false);
    let (status, explicit_json) = get_json(
        &router,
        &format!("/api/compare?base={base_id}&target={target_id}&format=json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{explicit_json}");
    assert_eq!(explicit_json, default_body);

    // CSV export: attachment headers, escaping and row coverage.
    let (status, headers, bytes) = get(
        &router,
        &format!("/api/compare?base={base_id}&target={target_id}&format=csv"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "text/csv; charset=utf-8");
    let disposition = header(&headers, "content-disposition");
    assert!(disposition.starts_with("attachment;"), "{disposition}");
    assert!(
        disposition.contains(&format!("fnet-compare-{base_id}-{target_id}.csv")),
        "{disposition}"
    );
    assert_security_headers(&headers);
    assert_no_store(&headers);
    let csv = String::from_utf8(bytes).unwrap();
    assert!(
        csv.starts_with("change,kind,level,frame,summary,detail,time,capture,feature,checkbox,seq,id,annotation,extra\r\n"),
        "{csv}"
    );
    assert!(csv.ends_with("\r\n"), "{csv}");
    assert!(csv.contains("added,flag,good,,"), "{csv}");
    assert!(csv.contains("removed,flag,good,,"), "{csv}");
    assert!(csv.contains("common,flag,good,,"), "{csv}");
    assert!(csv.contains("flag{added_flag}"), "{csv}");
    assert!(csv.contains("flag{removed_flag}"), "{csv}");
    assert!(csv.contains("flag{common_flag}"), "{csv}");
    assert!(
        csv.contains("msg=\"\"<script>alert('base')</script>, keep\"\"\""),
        "{csv}"
    );
    assert!(
        csv.contains("\"error 1（50.0%）\nwarn 1（50.0%）\""),
        "{csv}"
    );
    let expected_rows = 1 + ["added", "removed", "common"]
        .iter()
        .map(|key| default_body[key].as_array().unwrap().len())
        .sum::<usize>();
    assert_eq!(csv.matches("\r\n").count(), expected_rows, "{csv}");
    // The HTTP export is produced by the shared renderer the CLI also uses.
    assert_eq!(csv, compare_csv(&default_body), "{csv}");

    // HTML export: self-contained report, escaping, CSP and headers.
    let (status, headers, bytes) = get(
        &router,
        &format!("/api/compare?base={base_id}&target={target_id}&format=html"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "text/html; charset=utf-8");
    let disposition = header(&headers, "content-disposition");
    assert!(disposition.starts_with("attachment;"), "{disposition}");
    assert!(
        disposition.contains(&format!("fnet-compare-{base_id}-{target_id}.html")),
        "{disposition}"
    );
    assert_security_headers(&headers);
    assert_no_store(&headers);
    assert_eq!(
        header(&headers, "content-security-policy"),
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    );
    let html = String::from_utf8(bytes).unwrap();
    assert!(html.starts_with("<!doctype html>"), "{html}");
    assert!(html.contains("<html lang=\"zh-CN\">"), "{html}");
    assert!(html.contains("Fnet 任务对比报告"), "{html}");
    assert!(html.contains("统计摘要"), "{html}");
    assert!(
        html.contains("compare-added")
            && html.contains("compare-removed")
            && html.contains("compare-common"),
        "{html}"
    );
    assert!(html.contains("<table>"), "{html}");
    assert!(html.contains("@media print"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(&#x27;base&#x27;)&lt;/script&gt;"),
        "{html}"
    );
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"), "{html}");
    assert!(!html.contains("<script"), "{html}");
    assert!(!html.contains("<img"), "{html}");
    assert!(!html.contains("http://") && !html.contains("https://"), "{html}");
    // Same renderer as the CLI, ignoring only the generated timestamp.
    let normalize_generated = |text: &str| -> String {
        let Some(start) = text.find("生成时间：") else {
            return text.to_string();
        };
        let after = start + "生成时间：".len();
        let Some(end) = text[after..].find("</div>") else {
            return text.to_string();
        };
        format!("{}<TIME>{}", &text[..after], &text[after + end..])
    };
    assert_eq!(
        normalize_generated(&html),
        normalize_generated(&compare_html(&default_body)),
        "HTTP HTML export diverged from shared compare_html"
    );

    // Empty sections, case-insensitive format names and self-comparison.
    let (status, headers, bytes) = get(
        &router,
        &format!("/api/compare?base={base_id}&target={base_id}&format=HTML"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "text/html; charset=utf-8");
    let same_html = String::from_utf8(bytes).unwrap();
    assert!(same_html.contains("data-truncated=\"false\""), "{same_html}");
    assert!(same_html.contains("（无）"), "{same_html}");
    assert!(same_html.contains("flag{common_flag}"), "{same_html}");
    let (status, headers, _bytes) = get(
        &router,
        &format!("/api/compare?base={base_id}&target={target_id}&format=CSV"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "text/csv; charset=utf-8");

    // Unsupported format, missing ids, unknown jobs and token enforcement.
    let (status, body) = get_json(
        &router,
        &format!("/api/compare?base={base_id}&target={target_id}&format=xml"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "format 仅支持 json、csv、html 或 markdown");
    for format in ["csv", "html"] {
        let (status, body) =
            get_json(&router, &format!("/api/compare?base={base_id}&format={format}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "需要 base 和 target 任务 ID");
        let (status, body) = get_json(
            &router,
            &format!("/api/compare?base=0123456789abcdef&target=fedcba9876543210&format={format}"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "任务不存在");
        let (status, headers, bytes) = get_no_token(
            &router,
            &format!("/api/compare?base={base_id}&target={target_id}&format={format}"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_security_headers(&headers);
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["ok"], false);
        assert_eq!(body["error"], "无效的访问令牌，请刷新页面");
        let (status, _headers, bytes) = send(
            &router,
            "GET",
            &format!(
                "/api/compare?base={base_id}&target={target_id}&format={format}&token=wrong"
            ),
            None,
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"], "无效的访问令牌，请刷新页面");
        let (status, _headers, _bytes) = send(
            &router,
            "GET",
            &format!(
                "/api/compare?base={base_id}&target={target_id}&format={format}&token={TOKEN}"
            ),
            None,
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
}

#[tokio::test]
async fn compare_export_markdown_headers_shared_renderer_and_errors_contract() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let base_log = write_log(
        dir.path(),
        "compare_base.log",
        concat!(
            "2026-01-02T03:04:05Z info user=alice flag{common_flag} msg=\"<script>alert('base')</script>, keep\"\n",
            "2026-01-02T03:04:06Z warn user=alice flag{removed_flag} msg=gone\n",
        ),
    );
    let target_log = write_log(
        dir.path(),
        "compare_target.log",
        concat!(
            "2026-01-02T03:04:05Z info user=alice flag{common_flag} msg=\"<script>alert('base')</script>, keep\"\n",
            "2026-01-02T03:04:07Z error user=bob flag{added_flag} msg=\"<img src=x onerror=alert(1)>|pipe, new\"\n",
        ),
    );
    let features = ["checkBox_61", "checkBox_64"];
    let base_id = analyze(&router, &base_log, &features).await;
    let target_id = analyze(&router, &target_log, &features).await;

    let (status, default_body) =
        get_json(&router, &format!("/api/compare?base={base_id}&target={target_id}")).await;
    assert_eq!(status, StatusCode::OK, "{default_body}");

    // Markdown export: attachment headers, shared renderer and escaping.
    let (status, headers, bytes) = get(
        &router,
        &format!("/api/compare?base={base_id}&target={target_id}&format=markdown"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&headers, "content-type"),
        "text/markdown; charset=utf-8"
    );
    let disposition = header(&headers, "content-disposition");
    assert!(disposition.starts_with("attachment;"), "{disposition}");
    assert!(
        disposition.contains(&format!("fnet-compare-{base_id}-{target_id}.md")),
        "{disposition}"
    );
    assert_security_headers(&headers);
    assert_no_store(&headers);
    assert!(
        headers.get("content-security-policy").is_none(),
        "markdown attachment should not carry the HTML report CSP"
    );
    let markdown = String::from_utf8(bytes).unwrap();
    assert!(markdown.starts_with("# Fnet 任务对比报告\n\n"), "{markdown}");
    assert!(
        markdown.contains(&format!("- 基准任务：compare_base.log `{base_id}`\n")),
        "{markdown}"
    );
    assert!(
        markdown.contains(&format!("- 对比任务：compare_target.log `{target_id}`\n")),
        "{markdown}"
    );
    assert!(markdown.contains("- 生成时间："), "{markdown}");
    assert!(markdown.contains("- 是否截断：否\n"), "{markdown}");
    assert!(markdown.contains("## 统计摘要\n\n"), "{markdown}");
    assert!(
        markdown.contains("| 项目 | 数值 |\n| --- | ---: |\n"),
        "{markdown}"
    );
    assert!(markdown.contains("## 新增（Added）"), "{markdown}");
    assert!(markdown.contains("## 消失（Removed）"), "{markdown}");
    assert!(markdown.contains("## 共有（Common）"), "{markdown}");
    assert!(
        markdown.contains("| 变化 | 类别 | 级别 | 帧 | 功能 | 摘要 | 详情 |\n| --- | --- | --- | --- | --- | --- | --- |\n"),
        "{markdown}"
    );
    assert!(markdown.contains("flag{added_flag}"), "{markdown}");
    assert!(markdown.contains("flag{removed_flag}"), "{markdown}");
    assert!(markdown.contains("flag{common_flag}"), "{markdown}");
    assert!(
        markdown.contains("&lt;script&gt;alert('base')&lt;/script&gt;"),
        "{markdown}"
    );
    assert!(
        markdown.contains("&lt;img src=x onerror=alert(1)&gt;\\|pipe, new"),
        "{markdown}"
    );
    assert!(
        markdown.contains("error 1（50.0%）<br>warn 1（50.0%）"),
        "{markdown}"
    );
    assert!(!markdown.contains("<script"), "{markdown}");
    assert!(!markdown.contains("<img"), "{markdown}");
    // Same renderer as the CLI, ignoring only the generated timestamp line.
    let normalize_generated = |text: &str| -> String {
        text.lines()
            .map(|line| {
                if line.starts_with("- 生成时间：") {
                    "- 生成时间：<TIME>".to_string()
                } else {
                    line.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(
        normalize_generated(&markdown),
        normalize_generated(&compare_markdown(&default_body)),
        "HTTP Markdown export diverged from shared compare_markdown"
    );

    // Empty sections, case-insensitive format names and self-comparison.
    let (status, headers, bytes) = get(
        &router,
        &format!("/api/compare?base={base_id}&target={base_id}&format=Markdown"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&headers, "content-type"),
        "text/markdown; charset=utf-8"
    );
    let disposition = header(&headers, "content-disposition");
    assert!(
        disposition.contains(&format!("fnet-compare-{base_id}-{base_id}.md")),
        "{disposition}"
    );
    let same = String::from_utf8(bytes).unwrap();
    assert!(same.contains("- 是否截断：否\n"), "{same}");
    assert_eq!(same.matches("（无）").count(), 2, "{same}");
    assert_eq!(
        same.matches("| 变化 | 类别 | 级别 | 帧 | 功能 | 摘要 | 详情 |")
            .count(),
        1,
        "{same}"
    );
    assert!(same.contains("flag{common_flag}"), "{same}");

    // Missing ids, unknown jobs and token enforcement for markdown.
    let (status, body) =
        get_json(&router, &format!("/api/compare?base={base_id}&format=markdown")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "需要 base 和 target 任务 ID");
    let (status, body) = get_json(
        &router,
        "/api/compare?base=0123456789abcdef&target=fedcba9876543210&format=markdown",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "任务不存在");
    let (status, headers, bytes) = get_no_token(
        &router,
        &format!("/api/compare?base={base_id}&target={target_id}&format=markdown"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_security_headers(&headers);
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "无效的访问令牌，请刷新页面");
    let (status, headers, _bytes) = send(
        &router,
        "GET",
        &format!(
            "/api/compare?base={base_id}&target={target_id}&format=markdown&token={TOKEN}"
        ),
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&headers, "content-type"),
        "text/markdown; charset=utf-8"
    );

    // Existing CSV/HTML formats keep their headers and payloads.
    let (status, headers, _bytes) = get(
        &router,
        &format!("/api/compare?base={base_id}&target={target_id}&format=csv"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "text/csv; charset=utf-8");
    let (status, headers, _bytes) = get(
        &router,
        &format!("/api/compare?base={base_id}&target={target_id}&format=html"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&headers, "content-type"), "text/html; charset=utf-8");
    assert_eq!(
        header(&headers, "content-security-policy"),
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    );
}

#[tokio::test]
async fn rules_endpoints_upload_query_clear_and_errors() {
    let (dir, state) = test_state();
    let router = build_router(state.clone());

    let (status, body) = get_json(&router, "/api/rules").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["file"], "");
    assert_eq!(body["count"], 0);
    assert_eq!(body["names"], json!([]));
    assert_eq!(body["error"], "");

    let (status, body) = post_json(&router, "/api/rules", json!({"file": ""})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(body["file"], "");
    assert_eq!(body["count"], 0);

    let (status, body) = post_json(
        &router,
        "/api/rules",
        json!({"file": "/definitely/no/such/rules.txt"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "规则文件不存在");

    let invalid = write_log(dir.path(), "invalid.txt", "# only a comment\n");
    let (status, body) = post_json(
        &router,
        "/api/rules",
        json!({"file": invalid.to_string_lossy()}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("规则文件中没有可用的规则"));

    let rules_file = write_log(
        dir.path(),
        "fancy.txt",
        "look = password=(?=secret)secret\nback = (\\w+)=\\1\n",
    );
    let rules_path = rules_file.to_string_lossy().to_string();
    let (status, body) = post_json(&router, "/api/rules", json!({"file": rules_path})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["file"], rules_path);
    assert_eq!(body["count"], 2);
    let names: Vec<&str> = body["names"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert!(names.contains(&"look") && names.contains(&"back"), "{names:?}");

    let (status, info) = get_json(&router, "/api/rules").await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert_eq!(info["file"], rules_path);
    assert_eq!(info["count"], 2);
    assert_eq!(info["error"], "");
    let (_, config) = get_json(&router, "/api/config").await;
    assert_eq!(config["paths"]["rules_file"], rules_path);

    // Uploading invalid rules and empty payloads is rejected.
    let (status, _headers, bytes) = send(
        &router,
        "POST",
        "/api/upload",
        Some(TOKEN),
        &[
            ("X-Kind", "rules"),
            ("X-Filename", "bad.txt"),
            ("Content-Type", "application/octet-stream"),
        ],
        b"# nothing here\n".to_vec(),
    )
    .await;
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("规则文件中没有可用的规则"));

    let (status, _headers, bytes) = send(
        &router,
        "POST",
        "/api/upload",
        Some(TOKEN),
        &[("X-Filename", "empty.log")],
        Vec::new(),
    )
    .await;
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "上传内容为空");

    // Uploading valid fancy rules via /api/upload updates paths.rules_file.
    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/upload",
        Some(TOKEN),
        &[
            ("X-Kind", "rules"),
            ("X-Filename", "uploaded.txt"),
            ("Content-Type", "application/octet-stream"),
        ],
        b"alpha = alpha(?=beta)beta\nbeta = (foo)=\\1\n".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(header(&headers, "content-type").contains("application/json"));
    let uploaded: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(uploaded["ok"], true, "{uploaded}");
    assert_eq!(uploaded["count"], 2);
    let uploaded_path = uploaded["path"].as_str().unwrap().to_string();
    assert!(std::path::Path::new(&uploaded_path).is_file());
    let (_, config) = get_json(&router, "/api/config").await;
    assert_eq!(config["paths"]["rules_file"], uploaded_path);

    // Clearing the rules file via an empty POST /api/rules.
    let (status, body) = post_json(&router, "/api/rules", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(body["file"], "");
    assert_eq!(body["count"], 0);
    let (_, info) = get_json(&router, "/api/rules").await;
    assert_eq!(info["file"], "");
    assert_eq!(info["count"], 0);
    let _ = state;
}

#[tokio::test]
async fn decode_gzip_zlib_base64_and_limits() {
    let (_dir, state) = test_state();
    let router = build_router(state);

    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(b"flag{gzip_web_test}").unwrap();
    let gzip_b64 = base64::engine::general_purpose::STANDARD.encode(gzip.finish().unwrap());
    let (status, body) = post_json(&router, "/api/decode", json!({"text": gzip_b64})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    let candidates = body["candidates"].as_array().unwrap();
    assert!(
        candidates.iter().any(|item| item["label"] == "Gzip"
            && item["value"].as_str().unwrap_or("").contains("flag{gzip_web_test}")),
        "{candidates:?}"
    );
    assert!(body["flags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|flag| flag == "flag{gzip_web_test}"));

    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
    zlib.write_all(b"flag{zlib_web_test}").unwrap();
    let zlib_b64 = base64::engine::general_purpose::STANDARD.encode(zlib.finish().unwrap());
    let (status, body) = post_json(&router, "/api/decode", json!({"text": zlib_b64})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let candidates = body["candidates"].as_array().unwrap();
    assert!(
        candidates.iter().any(|item| item["label"] == "Zlib"
            && item["value"].as_str().unwrap_or("").contains("flag{zlib_web_test}")),
        "{candidates:?}"
    );
    assert!(body["flags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|flag| flag == "flag{zlib_web_test}"));

    let plain_b64 = base64::engine::general_purpose::STANDARD.encode(b"flag{b64_web_test}");
    let (status, body) = post_json(&router, "/api/decode", json!({"text": plain_b64})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["label"] == "Base64"
            && item["value"].as_str().unwrap_or("").contains("flag{b64_web_test}")));

    let (status, body) = post_json(&router, "/api/decode", json!({"text": ""})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["candidates"][0]["label"], "原始文本（未识别编码）");
    assert_eq!(body["candidates"][0]["value"], "");
    assert_eq!(body["flags"], json!([]));

    let huge = "a".repeat(fnet_web::MAX_DECODE_TEXT + 1);
    let (status, body) = post_json(&router, "/api/decode", json!({"text": huge})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "文本过长（上限 2 MiB）");

    let (status, body) = post_raw(
        &router,
        "/api/decode",
        Some("application/json"),
        b"{not json".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("JSON 解析失败"));
    let (status, body) = post_raw(
        &router,
        "/api/decode",
        Some("application/json"),
        b"[]".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "JSON 必须是对象");
}

#[tokio::test]
async fn smb_hints_contract_and_errors() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let (status, body) = get_json(&router, "/api/smb/hints").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "缺少任务 ID");

    let (status, body) = get_json(&router, "/api/smb/hints?job=0123456789abcdef").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");

    let log = write_log(dir.path(), "hints.log", SAMPLE_LOG);
    let job_id = analyze(&router, &log, &["checkBox_61"]).await;
    let (status, body) =
        get_json(&router, &format!("/api/smb/hints?job={job_id}&stream=0")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert_eq!(body["job"], job_id);
    assert_eq!(body["stream"], "0");
    assert_eq!(body["cracked"], json!([]));
    assert!(body["hints"].is_object());
    assert!(body["sources"].is_object());
    assert!(body["accounts"].is_array());
    assert!(body["notes"].is_array());
    for field in ["password", "nt_hash", "session_key", "user", "domain"] {
        assert_eq!(body["hints"][field], "", "hints.{field}: {body}");
        assert_eq!(body["sources"][field], "", "sources.{field}: {body}");
    }
    assert_eq!(body["hints"]["stream"], "0");
    assert_eq!(body["sources"]["stream"], "用户指定的 TCP 流");
    assert!(body["notes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|note| note == "TCP 流 0 来自 用户指定的 TCP 流"));

    let (status, body) = get_json(&router, &format!("/api/smb/hints?job={job_id}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["stream"], "");
    assert_eq!(body["hints"]["stream"], "");
    assert_eq!(body["sources"]["stream"], "");
}

#[tokio::test]
async fn config_action_batch_and_generic_error_paths() {
    let (dir, state) = test_state();
    let router = build_router(state);
    let log = write_log(dir.path(), "errors.log", SAMPLE_LOG);
    let log_arg = log.to_string_lossy().to_string();

    // Config endpoint parsing and validation.
    let (status, body) = post_raw(&router, "/api/config", None, Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true);
    assert!(body["config"].is_object());
    let (status, body) = post_raw(
        &router,
        "/api/config",
        Some("application/json"),
        b"{bad".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("JSON 解析失败"));
    let (status, body) = post_raw(
        &router,
        "/api/config",
        Some("application/json"),
        b"[]".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "JSON 必须是对象");
    let (status, body) = post_json(&router, "/api/config", json!({"section": "bogus"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "未知配置节");
    let (status, body) = post_json(&router, "/api/config", json!({"values": []})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "values 必须是对象");

    // Action endpoint.
    let (status, body) = post_json(&router, "/api/action", json!({"action": "update_check"})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["text"].as_str().unwrap().contains("不主动联网"));
    let (status, body) = post_json(&router, "/api/action", json!({"action": "save_config"})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["text"], "配置已保存");
    let (status, body) = post_json(&router, "/api/action", json!({"action": "reload_config"})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["config"].is_object());
    let (status, body) = post_json(
        &router,
        "/api/action",
        json!({"action": "open_url", "url": "ftp://example.test"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "仅支持 http(s) URL");
    let (status, body) = post_json(&router, "/api/action", json!({"action": "nope"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "未知操作: nope");

    // Batch validation.
    let (status, body) = post_json(&router, "/api/batch", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "pcaps 必须是非空数组");
    let (status, body) = post_json(&router, "/api/batch", json!({"pcaps": []})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "pcaps 必须是非空数组");
    let (status, body) = post_json(&router, "/api/batch", json!({"pcaps": ["/x", 1]})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "pcaps 中只能包含路径字符串");
    let (status, body) = post_json(
        &router,
        "/api/batch",
        json!({"pcaps": ["/definitely/no/such/file.pcap"], "features": ["checkBox_10"]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("输入文件不存在"));
    let (status, body) = post_json(&router, "/api/batch/reorder", json!({"ids": "nope"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "ids 必须是数组");
    let (status, body) = post_json(&router, "/api/batch/reorder", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["summary"].is_object());
    let (status, body) =
        post_json(&router, "/api/batch/concurrency", json!({"concurrency": 2})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["summary"].is_object());
    let (status, body) = get_json(&router, "/api/batch/report").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "没有可用于合并报告的任务");

    // Compare / replay / packet / topology error paths.
    let (status, body) = get_json(&router, "/api/compare").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "需要 base 和 target 任务 ID");
    let (status, body) =
        get_json(&router, "/api/compare?base=0123456789abcdef&target=fedcba9876543210").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在");
    let (status, body) = get_json(&router, "/api/packet?job=x&frame=abc").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "帧号无效");
    let (status, body) = get_json(&router, "/api/packet?job=0123456789abcdef&frame=1").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在或流量包已被删除");
    let (status, body) = get_json(&router, "/api/topology?job=0123456789abcdef").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在或流量包已被删除");
    let (status, body) = post_json(&router, "/api/replay", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "需要任务 ID");
    let (status, body) = post_json(&router, "/api/replay", json!({"job": "x"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "需要 stream 或 frame 参数");
    let (status, body) =
        post_json(&router, "/api/replay", json!({"job": "0123456789abcdef", "frame": "1"}))
            .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "任务不存在或流量包已被删除");

    // Analyze input validation.
    let (status, body) = post_json(&router, "/api/analyze", json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["ok"], false);
    assert!(body["error"].as_str().unwrap().contains("输入文件不存在"));
    let (status, body) = post_json(
        &router,
        "/api/analyze",
        json!({"pcap": log_arg, "features": "checkBox_61"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "features 必须是数组，params 必须是对象");
    let (status, body) = post_json(
        &router,
        "/api/analyze",
        json!({"pcap": log_arg, "features": ["checkBox_61"], "params": ["x"]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "features 必须是数组，params 必须是对象");
    let exe = dir.path().join("bad.exe");
    std::fs::write(&exe, [0u8, 1, 2, 3, 0xff, 0xfe]).unwrap();
    let (status, body) = post_json(
        &router,
        "/api/analyze",
        json!({"pcap": exe.to_string_lossy(), "features": ["checkBox_10"]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("仅支持 pcap / pcapng"));

    // Every JSON POST endpoint rejects malformed JSON consistently.
    for uri in [
        "/api/config",
        "/api/rules",
        "/api/action",
        "/api/decode",
        "/api/annotations",
        "/api/analyze",
        "/api/batch",
        "/api/batch/reorder",
        "/api/batch/concurrency",
        "/api/capture/start",
        "/api/capture/stop",
        "/api/smb/decrypt",
        "/api/replay",
        "/api/crack",
        "/api/ntlmcrack",
        "/api/payload/crack",
        "/api/crack/cancel",
        "/api/ntlmcrack/cancel",
    ] {
        let (status, body) = post_raw(
            &router,
            uri,
            Some("application/json"),
            b"{not json".to_vec(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
        assert!(
            body["error"].as_str().unwrap_or("").contains("JSON 解析失败"),
            "{uri}: {body}"
        );
    }

    // Oversized JSON body (both Content-Length and streamed length paths).
    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/config",
        Some(TOKEN),
        &[
            ("Content-Type", "application/json"),
            ("Content-Length", "5000000"),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "请求体过大");
    let mut huge = Vec::with_capacity(fnet_web::MAX_JSON + 32);
    huge.extend_from_slice(b"{\"text\":\"");
    huge.extend(std::iter::repeat(b'a').take(fnet_web::MAX_JSON));
    huge.extend_from_slice(b"\"}");
    let (status, headers, bytes) = send(
        &router,
        "POST",
        "/api/decode",
        Some(TOKEN),
        &[("Content-Type", "application/json")],
        huge,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_security_headers(&headers);
    assert_no_store(&headers);
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"], "请求体过大");

    let (status, body) = post_json(&router, "/api/shutdown", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(body["message"], "服务正在关闭");
}

#[tokio::test]
async fn auth_contract_and_unknown_routes() {
    let (_dir, state) = test_state();
    let router = build_router(state);

    let (status, body) = get_json(&router, "/api/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(body["version"], fnet_core::VERSION);

    let (status, _, _) = send(&router, "GET", "/api/health", Some("wrong"), &[], Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "/api/health stays public");

    let (status, body) = get_json_no_token(&router, "/api/jobs?token=test-token").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);

    let (status, body) = get_json_no_token(&router, "/api/jobs").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"], "无效的访问令牌，请刷新页面");

    let (status, body) = post_json_no_token(&router, "/api/analyze", json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "无效的访问令牌，请刷新页面");

    let (status, _, bytes) =
        send(&router, "GET", "/api/jobs", Some("wrong"), &[], Vec::new()).await;
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "无效的访问令牌，请刷新页面");

    let (status, _, bytes) =
        send(&router, "GET", "/api/jobs?token=wrong", None, &[], Vec::new()).await;
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "无效的访问令牌，请刷新页面");

    let (status, body) = get_json_no_token(&router, "/api/nope").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "无效的访问令牌，请刷新页面");
    let (status, body) = get_json(&router, "/api/nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "未找到");
    let (status, body) = post_json(&router, "/api/health", json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "未找到");
    let (status, body) = get_json(&router, "/nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "未找到");
}
