import "./globals.css";

import { AuthProvider } from "@/components/auth-provider";

export const metadata = {
  title: "WebGuard",
  description: "Authenticated malware and phishing analysis workspace.",
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>
        <AuthProvider>{children}</AuthProvider>
      </body>
    </html>
  );
}
