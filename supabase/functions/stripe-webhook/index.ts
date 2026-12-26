import { createClient } from "https://esm.sh/@supabase/supabase-js@2.45.0";

const secret = Deno.env.get("STRIPE_WEBHOOK_SECRET") || "";
const sb = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

async function validSig(body: string, header: string): Promise<boolean> {
  if (!secret) return false;
  const parts = Object.fromEntries(header.split(",").map((x) => x.split("=") as [string, string]));
  const t = parts["t"], v1 = parts["v1"];
  if (!t || !v1 || Math.abs(Date.now() / 1000 - Number(t)) > 300) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(t + "." + body));
  const hex = Array.from(new Uint8Array(mac)).map((b) => b.toString(16).padStart(2, "0")).join("");
  return hex === v1;
}

Deno.serve(async (req) => {
  const body = await req.text();
  if (!(await validSig(body, req.headers.get("stripe-signature") || ""))) return new Response("bad signature", { status: 400 });
  const ev = JSON.parse(body);
  const o = ev.data.object;
  if (ev.type === "checkout.session.completed" && o.client_reference_id) {
    const until = Date.now() + 32 * 864e5;
    await sb.from("docs").upsert({ path: "premium/" + o.client_reference_id, parent: "premium", id: o.client_reference_id, data: { uid: o.client_reference_id, until, customer: o.customer } });
  } else if (ev.type === "invoice.paid" && o.customer) {
    const { data } = await sb.from("docs").select("path,id,data").eq("parent", "premium").eq("data->>customer", o.customer).limit(1);
    if (data && data[0]) await sb.from("docs").update({ data: { ...data[0].data, until: Date.now() + 32 * 864e5 } }).eq("path", data[0].path);
  }
  return new Response("ok");
});
