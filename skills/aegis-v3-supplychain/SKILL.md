---
name: aegis-v3-supplychain
description: SBOM + reachability: chỉ báo CVE của dependency khi hàm lỗi thực sự được gọi từ code ứng dụng; kèm RAG TF-IDF cho CWE/CVE/doc. Use khi cần giảm nhiễu SCA.
---

# Aegis Supply-Chain Reachability

Code: `aegis/context/sca.py`. `parse_sbom` (requirements.txt, package.json), rồi `sca_findings(root, advisories)` trả (reachable, dropped_unreachable).
- Advisory cần `symbols` (hàm lỗi, vd `yaml.load`).
- Metric: tỉ lệ advisory bị loại vì không reachable, và không mất CVE khai thác được.
