# Bộ tác tử SAST bổ sung cho AgentGG

## Mục đích và phạm vi

Bốn tác tử trong `integrations/agentgg/aegis-sast-agents/` hướng dẫn AgentGG xem xét mã nguồn tĩnh: phân quyền và danh tính; API và logic nghiệp vụ; SQL, lệnh hệ thống và đường dẫn; bí mật và nguồn gốc phần mềm. Chúng là hướng dẫn phân tích viết riêng cho Aegis, tham khảo chủ đề từ [Penligent AIPentest Skills](https://github.com/penligent/AIPentest_Skills) tại commit `ac8f54233830fdd428f9924b3d77b842b7d80119`; không phải bản sao hay bản chuyển đổi chính thức của kho đó. Kho Penligent được rà soát không có tệp giấy phép; không đưa nguyên văn các skill của họ vào kho này.

Khi chạy AgentGG qua bộ điều phối Aegis với bản AgentGG trong dự án và danh mục chính thức đã được cài, lệnh quét chọn các nhóm mặc định của AgentGG rồi thêm bốn tác tử này. Nhóm `deep` vẫn là lựa chọn riêng. Nếu danh mục chính thức chưa có, AgentGG chạy như trước để tự cài danh mục; lần quét đó chưa tự chọn bốn tác tử mới. Nạp thủ công với CLI trong thư mục `integrations/agentgg`: `agentgg scan <thu_muc> -o <thu_muc_ket_qua> -t aegis-sast-agents/`. Lệnh thủ công này chỉ chọn bốn tác tử, không tự thêm danh mục mặc định.

Việc chọn tác tử chỉ đưa hướng dẫn vào kế hoạch quét; từng tác tử có chạy hay không còn phụ thuộc loại tệp, điều kiện lựa chọn, cấu hình mô hình và kết quả lần chạy. Không có nghĩa toàn bộ loại lỗi đã được phát hiện hoặc kiểm chứng. Các tác tử chỉ yêu cầu đọc mã, không gọi mục tiêu hay xác thực bằng thông tin bí mật.

## Những bộ được nhắc đến

- **Penligent:** bộ gốc gồm nhiều hướng dẫn kiểm thử động, API và môi trường triển khai; không đồng nhất với các bộ phân tích tĩnh ở đây. Nguồn gốc từng chủ đề được giữ lại ở liên kết trên. Việc dùng các quy trình kiểm thử động cần một luồng và cấu hình riêng.
- **Semgrep:** kho đã có luật tại `rules/semgrep-oss-full` và các luật được chọn ở `rules/curated-owasp4`. Semgrep là bộ máy và luật phát hiện, không phải `SKILL.md`. Nhánh Semgrep trong bộ điều phối hiện gọi `--config auto`, không mặc định đồng nghĩa với việc đã chạy các gói `p/owasp-top-10` hoặc `p/r2c-security-audit`; muốn dùng những hồ sơ đó cần cấu hình và đo riêng.
- **Kiểm tra SQL và lệnh:** tác tử Aegis mới phân tích đường đi tới câu lệnh SQL và lệnh hệ thống, nhưng không phải hai tệp `sql_request_validator.py` và `dangerous_command_hook.py`; chưa tìm thấy nguồn chính thức xác minh hai tệp này. Đây không phải cơ chế chặn lệnh thực thi.
- **Bí mật trong lịch sử Git:** tác tử bí mật chỉ xem tệp được cung cấp cho nó. Đã thêm chương trình gọi [Gitleaks](https://github.com/gitleaks/gitleaks) để quét lịch sử cục bộ, nhưng chưa tích hợp kết quả vào giao diện hay pipeline Aegis. Gitleaks 8.30.1 đã được cài cục bộ ở `.aegis_cache/tools/` trên máy hiện tại; thư mục này không được Git theo dõi. Trên máy khác có Go, cài lại bằng `go install github.com/zricethezav/gitleaks/v8@v8.30.1` và đưa `gitleaks` vào PATH. Chỉ chạy khi chủ động lựa chọn kho cần quét:

  ```powershell
  python scripts/scan_git_secrets.py <thu-muc-kho> --output <bao-cao-ngoai-git.json>
  ```

  Chương trình quét các tham chiếu Git hiện có, yêu cầu Gitleaks che bí mật và chỉ lưu quy tắc, đường dẫn, dòng, commit; mã trả về 0 là không thấy cảnh báo, 1 là có cảnh báo, 2 là lỗi. Kiểm tra và bảo vệ báo cáo trước khi chia sẻ; phát hiện cần được xác minh, không sử dụng thông tin bí mật để thử đăng nhập. Bản sao Git nông hoặc thiếu nhánh không chứa toàn bộ lịch sử. Không tự động cài hoặc chạy TruffleHog.
- **Shannon:** bộ kết nối hiện tại gọi chương trình ngoài, chưa có đường nạp bốn tác tử này vào Shannon. Không khẳng định Shannon đã dùng chúng hoặc đã xác minh động.

## Kiểm tra

Chạy `pnpm --prefix integrations/agentgg agentgg agents lint aegis-sast-agents` để xác thực định dạng; kiểm thử bằng `python -m pytest tests/test_git_secret_scan.py tests/test_agentgg_sast_agents.py tests/test_enterprise_pipeline.py -q`. Kiểm thử Gitleaks dùng kho Git tạm với bí mật giả đã xóa; nếu chưa cài Gitleaks thì kiểm thử này được bỏ qua. Để chứng minh chất lượng phát hiện cần chạy mô hình và bộ dữ liệu có nhãn; kiểm thử định dạng hoặc lựa chọn tác tử không chứng minh kết quả phát hiện.
