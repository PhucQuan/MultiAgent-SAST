---
name: aegis-v3-spec-agent
description: Sinh và kiểm chứng taint spec (source/sink/sanitizer theo CWE) bằng LLM cho framework Semgrep/CodeQL chưa hỗ trợ (FastAPI, NestJS...). Use when recall của scanner thấp trên một framework, hoặc khi cần rule mới có bằng chứng kiểm chứng.
---

# Aegis Spec Agent (hướng SemTaint)

Code: `aegis/spec/`. Đọc `references/spec-protocol.md` trước khi chạy.

## Quy trình
1. `call_edges.ambiguous_edges`: static trước; chỉ call edge mơ hồ mới gửi LLM.
2. `taint_labeler.label`: LLM phân loại API ứng viên theo CWE. Symbol không có thật trong project bị loại (grounding).
3. `verifier.verify`: sinh test dương/âm; spec chỉ được nhận khi bắt dương và bỏ âm.
4. `emitter.to_semgrep_rule` / `to_codeql_mad`: xuất artifact chạy được.

## Quy tắc
- Không bao giờ nhận spec chưa kiểm chứng vào pipeline.
- Báo cáo tỉ lệ spec được nhận và recall trước/sau khi nạp spec.
- Chạy: `aegis scan <path> --spec CWE-78 CWE-89`.
