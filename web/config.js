// Prototype domain map: proxy origin (ank server + KT behind one nginx) and
// the Authelia portal per company domain. The web client is served from the
// same origin for its own domain; other domains are reached cross-origin
// (open endpoints only: KT reads and POST /messages).
const ANK_DOMAINS = {
  "company1.com": { origin: "https://127.0.0.1:8443", portal: "https://127.0.0.1:9091" },
  "company2.org": { origin: "https://127.0.0.1:9443", portal: "https://127.0.0.1:9092" },
};