import type { Metadata } from "next";
import { AuthGate } from "@/components/auth-gate";
import "./globals.css";

export const metadata: Metadata = {
  title: "Aegis Security — SAST Platform",
  description: "Enterprise static application security testing & AI remediation console.",
};

const htmlClassName = "h-full antialiased";

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={htmlClassName} suppressHydrationWarning>
      <head>
        <script
          dangerouslySetInnerHTML={{
            __html: `var t=localStorage.getItem("aegis_theme");if(t!=="light"&&t!=="dark")t=matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light";document.documentElement.dataset.theme=t;if(t==="dark")document.documentElement.classList.add("dark")`,
          }}
        />
      </head>
      <body
        className="min-h-full bg-background text-foreground"
        suppressHydrationWarning
      >
        <AuthGate>{children}</AuthGate>
      </body>
    </html>
  );
}
