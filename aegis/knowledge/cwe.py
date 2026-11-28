"""Tên và định nghĩa ngắn của các loại lỗi (CWE) mà Aegis gặp, để đưa vào hồ sơ cảnh báo.

Lý do: nếu chỉ có số hiệu, LLM có thể nhớ nhầm số hiệu thành loại lỗi khác (đã quan sát: CWE-501 bị hiểu thành "lộ thông tin
nhạy cảm"). Đặt AEGIS_CWE_DEFS=0 để tắt, dùng khi cần tái hiện các số đo cũ.
"""
from __future__ import annotations

import os

CWE: dict[str, tuple[str, str]] = {
    "CWE-22": ("Path Traversal", "đường dẫn tệp do người dùng điều khiển được dùng để truy cập tệp ngoài thư mục cho phép"),
    "CWE-78": ("OS Command Injection", "dữ liệu người dùng được đưa vào lệnh hệ điều hành mà không vô hiệu hóa ký tự đặc biệt"),
    "CWE-79": ("Cross-site Scripting (XSS)", "dữ liệu người dùng được đưa vào trang web trả về mà không mã hóa, trình duyệt có thể chạy mã"),
    "CWE-89": ("SQL Injection", "dữ liệu người dùng được ghép vào câu truy vấn SQL thay vì dùng tham số hóa"),
    "CWE-90": ("LDAP Injection", "dữ liệu người dùng được ghép vào bộ lọc hoặc truy vấn LDAP mà không vô hiệu hóa ký tự đặc biệt"),
    "CWE-94": ("Code Injection", "dữ liệu người dùng được thực thi như mã (eval, exec, biên dịch động, mẫu)"),
    "CWE-327": ("Use of a Broken or Risky Cryptographic Algorithm", "dùng thuật toán mã hóa hoặc băm đã bị phá hoặc không an toàn"),
    "CWE-328": ("Use of Weak Hash", "dùng hàm băm yếu (ví dụ MD5, SHA-1) cho mục đích bảo mật"),
    "CWE-330": ("Use of Insufficiently Random Values", "dùng bộ sinh số ngẫu nhiên không an toàn mật mã cho giá trị cần khó đoán"),
    "CWE-501": ("Trust Boundary Violation", "dữ liệu chưa kiểm tra từ người dùng được ghi vào cấu trúc được coi là đáng tin (ví dụ phiên làm việc, "
               "khóa hoặc giá trị trong session), nên phần mã sau đó có thể tin nhầm nó. Không liên quan đến việc dữ liệu có nhạy cảm hay không"),
    "CWE-502": ("Deserialization of Untrusted Data", "dữ liệu không tin cậy được giải tuần tự hóa bằng cơ chế có thể tạo đối tượng hoặc chạy mã tùy ý"),
    "CWE-601": ("URL Redirection to Untrusted Site (Open Redirect)", "địa chỉ chuyển hướng do người dùng điều khiển được mà không kiểm tra"),
    "CWE-611": ("Improper Restriction of XML External Entity Reference (XXE)", "trình phân tích XML xử lý thực thể ngoài, cho phép đọc tệp hoặc gọi mạng. Lưu ý: thư viện chuẩn của Python (xml.sax, xml.dom.minidom, xml.etree) mặc định không xử lý thực thể ngoài từ phiên bản 3.7.1; chỉ nguy hiểm khi bật rõ feature_external_ges, dùng lxml với resolve_entities, hoặc xử lý DTD không an toàn"),
    "CWE-614": ("Sensitive Cookie Without 'Secure' Attribute", "cookie được đặt mà không có cờ secure nên có thể bị gửi qua kênh không mã hóa"),
    "CWE-643": ("XPath Injection", "dữ liệu người dùng được ghép vào truy vấn XPath mà không vô hiệu hóa ký tự đặc biệt"),
    "CWE-918": ("Server-Side Request Forgery (SSRF)", "máy chủ gửi yêu cầu tới địa chỉ do người dùng điều khiển được"),
}


def describe(cwe: str) -> str | None:
    if os.environ.get("AEGIS_CWE_DEFS", "1") == "0":
        return None
    hit = CWE.get((cwe or "").strip().upper())
    return f"{cwe} = {hit[0]}: {hit[1]}" if hit else None
