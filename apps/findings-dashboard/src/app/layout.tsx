import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "MultiAgentSAST",
  description: "Multi-agent static application security testing review console.",
};

const htmlClassName = "h-full antialiased";

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="vi" className={htmlClassName} suppressHydrationWarning>
      <body
        className="min-h-full bg-background text-foreground"
        suppressHydrationWarning
      >
        {children}
      </body>
    </html>
  );
}
