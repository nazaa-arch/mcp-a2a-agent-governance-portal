import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "MCP + A2A Unified Agent Governance Portal",
  description:
    "Unified control plane for MCP tool servers and Linux Foundation A2A agents: inventory, GitLab-style access policies, and security incident tracking.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
