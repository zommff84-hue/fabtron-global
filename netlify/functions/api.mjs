import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const J = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", ...headers } });

// ---- Login token (signed cookie, server ko kuch yaad rakhna nahi padta) ----
const secret = () => process.env.SESSION_SECRET || (process.env.ADMIN_ID || "") + "|" + (process.env.ADMIN_PASS || "");
const mac = s => crypto.createHmac("sha256", secret()).update(s).digest("base64url");
const makeToken = () => {
  const p = Buffer.from(JSON.stringify({ exp: Date.now() + 8 * 3600e3 })).toString("base64url");
  return p + "." + mac(p);
};
const okToken = t => {
  const [p, m] = (t || "").split(".");
  if (!p || !m) return false;
  const a = Buffer.from(m), b = Buffer.from(mac(p));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  try { return JSON.parse(Buffer.from(p, "base64url").toString()).exp > Date.now(); } catch { return false; }
};
const cookieToken = req => ((req.headers.get("cookie") || "").split("; ").find(c => c.startsWith("t=")) || "").slice(2);
const h = s => crypto.createHash("sha256").update(String(s)).digest();
const same = (a, b) => crypto.timingSafeEqual(h(a), h(b));

export default async (req) => {
  const url = new URL(req.url);
  const [route, id] = url.pathname.replace(/^\/api\/?/, "").split("/").filter(Boolean);
  const m = req.method;
  const products = getStore("products"), photos = getStore("photos");
  const load = async () => (await products.get("list", { type: "json" })) || [];
  const save = list => products.setJSON("list", list);
  const authed = okToken(cookieToken(req));
  const needLogin = () => J({ error: "Pehle login karo" }, 401);
  const delPhoto = p => p && p.photo ? photos.delete(p.photo.split("/").pop()) : null;

  async function readForm() {
    const fd = await req.formData();
    const f = fd.get("photo");
    let photo = null;
    if (f && typeof f !== "string" && f.size > 0) {
      if (!/^image\//.test(f.type) || f.size > 4 * 1024 * 1024) throw new Error("Photo image honi chahiye, 4 MB se chhoti");
      const pid = crypto.randomBytes(6).toString("hex");
      await photos.set(pid, await f.arrayBuffer());
      photo = "/api/photo/" + pid;
    }
    return {
      photo,
      name: String(fd.get("name") || "").trim(),
      category: String(fd.get("category") || "").trim(),
      price: Number(fd.get("price")) || 0,
      description: String(fd.get("description") || "").trim()
    };
  }

  try {
    if (route === "login" && m === "POST") {
      if (!process.env.ADMIN_ID || !process.env.ADMIN_PASS)
        return J({ error: "Netlify mein ADMIN_ID aur ADMIN_PASS set karo" }, 500);
      const b = await req.json().catch(() => ({}));
      if (same(b.id || "", process.env.ADMIN_ID) && same(b.password || "", process.env.ADMIN_PASS))
        return J({ ok: true }, 200, { "Set-Cookie": `t=${makeToken()}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800` });
      await new Promise(r => setTimeout(r, 800));
      return J({ error: "ID ya password galat hai" }, 401);
    }
    if (route === "logout" && m === "POST")
      return J({ ok: true }, 200, { "Set-Cookie": "t=; HttpOnly; Secure; Path=/; Max-Age=0" });
    if (route === "me") return authed ? J({ ok: true }) : needLogin();

    if (route === "photo" && m === "GET") {
      if (!/^[a-f0-9]{12}$/.test(id || "")) return J({ error: "Nahi mila" }, 404);
      const data = await photos.get(id, { type: "arrayBuffer" });
      if (!data) return J({ error: "Nahi mila" }, 404);
      return new Response(data, { headers: { "Content-Type": "image/jpeg", "Cache-Control": "public, max-age=31536000, immutable" } });
    }

    if (route === "products") {
      if (m === "GET" && !id) return J(await load());
      if (!authed) return needLogin();
      if (m === "POST") {
        const f = await readForm();
        if (!f.name) return J({ error: "Product ka naam zaroori hai" }, 400);
        const p = { id: crypto.randomBytes(4).toString("hex"), name: f.name, category: f.category, price: f.price, description: f.description, photo: f.photo || "" };
        const list = await load(); list.unshift(p); await save(list);
        return J(p);
      }
      const list = await load(), p = list.find(x => x.id === id);
      if (!p) return J({ error: "Product nahi mila" }, 404);
      if (m === "PUT") {
        const f = await readForm();
        p.name = f.name || p.name; p.category = f.category; p.price = f.price; p.description = f.description;
        if (f.photo) { await delPhoto(p); p.photo = f.photo; }
        await save(list); return J(p);
      }
      if (m === "DELETE") { await delPhoto(p); await save(list.filter(x => x !== p)); return J({ ok: true }); }
    }
    return J({ error: "Nahi mila" }, 404);
  } catch (e) {
    return J({ error: e.message || "Server error" }, 500);
  }
};

export const config = { path: "/api/*" };
