import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  devIndicators: false,
  // Cho phép mở bảng điều khiển bằng 127.0.0.1 ở chế độ dev (mặc định Next chặn nên trang không chạy JavaScript)
  allowedDevOrigins: ["127.0.0.1", "localhost"],
};

export default nextConfig;
