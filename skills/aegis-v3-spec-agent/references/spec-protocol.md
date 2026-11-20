# Spec protocol
- Đầu vào: danh sách symbol thật từ project (`collect_api_symbols`), CWE, ngôn ngữ.
- Đầu ra bắt buộc JSON `{"sources":[],"sinks":[],"sanitizers":[]}`; mọi phần tử phải thuộc danh sách đầu vào.
- Kiểm chứng: test dương (source tới sink) phải có finding, test âm (qua sanitizer/hằng số) không có.
- Metric: accepted/requested, recall delta, FP delta, token/spec.
- Rủi ro: spec quá rộng gây FP; luôn đo FP delta trên tập dev trước khi bật.
