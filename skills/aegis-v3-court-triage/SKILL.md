---
name: aegis-v3-court-triage
description: Triage finding bằng tòa án giả lập (Prosecutor/Defense/Judge, rebuttal) với evidence có ref kiểm chứng, policy bằng code và abstain theo ngưỡng. Use khi cần giảm false positive mà giữ recall, hoặc so sánh debate với single-agent.
---

# Aegis Court Triage (hướng VulTrial)

Code: `aegis/triage/`. Đọc `references/court-protocol.md`.

## Chiến lược (cùng Evidence Pack)
S0 không lọc, S1 single-LLM, S2 agent+tool, S3 Court, S4 Court+abstain(tau).

## Bất biến
- Kết luận false_positive PHẢI trích `ref` có trong Evidence Pack, nếu không thì ABSTAIN (`policy.py`, bằng code).
- LLM hỏng hoặc JSON sai thì ABSTAIN (fail-open), không bao giờ suppress.
- `--mode product`: High/Critical không bị suppress. `--mode research`: cho phép, để đo recall-loss thật.
- Playbook AgentGG (`aegis/knowledge/agentgg.py`) được thêm vào evidence như `doc` (tắt bằng `--no-playbook`).
