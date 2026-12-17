import { NextResponse } from "next/server";

export function middleware(request) {
  const cookie = request.headers.get("cookie") || "";
  if (!cookie.includes("crucible_session=ok")) {
    return NextResponse.redirect(new globalThis.URL("/login", request.url));
  }
  return NextResponse.next();
}

export const config = { matcher: ["/admin", "/admin/:path*"] };
