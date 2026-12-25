/**
 * These Next.js routes read local report files and start local processes. They are for a personal machine only and know
 * nothing about users, so they are switched off when the workspace requires sign-in (AEGIS_AUTH=required).
 */
export function refuseWhenShared(): Response | null {
  const mode = (process.env.AEGIS_AUTH ?? "off").toLowerCase();
  if (!["required", "on", "1", "true"].includes(mode)) return null;
  return Response.json({ error: "Local file access is disabled on a shared workspace.", reports: [] }, { status: 403 });
}
