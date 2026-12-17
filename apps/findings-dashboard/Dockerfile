# Bảng điều khiển Next.js, dựng sẵn trong ảnh (không chạy npm trên thư mục của máy chủ).
FROM node:20-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# Địa chỉ API được nhúng lúc dựng; trình duyệt của người dùng gọi tới địa chỉ này
ARG NEXT_PUBLIC_AEGIS_API_URL=http://localhost:8000
ENV NEXT_PUBLIC_AEGIS_API_URL=$NEXT_PUBLIC_AEGIS_API_URL NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:20-alpine
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1
# next.config.ts cần typescript lúc chạy, nên giữ nguyên node_modules của bước dựng
COPY --from=build /app/package.json /app/next.config.ts ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/.next ./.next
COPY --from=build /app/public ./public
EXPOSE 3000
CMD ["npm", "run", "start", "--", "-p", "3000", "-H", "0.0.0.0"]
