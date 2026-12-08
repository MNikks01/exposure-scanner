// k6 run -e BASE_URL=http://localhost:3000 -e API_KEY=esk_... load/k6.js
// The API's load is dashboards reading targets, scan lists and reports, plus customers adding targets. Scans themselves
// run in the worker and are paced by SCAN_CONCURRENCY, so they are not load-tested here.
// Run the API with SKIP_DOMAIN_VERIFICATION=true (to seed a verified target) and RATE_LIMIT_PER_MINUTE raised for one IP.
import http from "k6/http";
import { check, sleep } from "k6";

const BASE = __ENV.BASE_URL || "http://localhost:3000";
const AUTH = { headers: { authorization: `Bearer ${__ENV.API_KEY}`, "content-type": "application/json" } };

export const options = {
  scenarios: {
    // Ramped: 150 sockets opened in the same instant overflow macOS's listen backlog (somaxconn 128) and get reset.
    readers: {
      executor: "ramping-vus",
      exec: "read",
      stages: [
        { duration: "5s", target: 50 },
        { duration: "35s", target: 50 },
      ],
    },
    creators: { executor: "constant-arrival-rate", exec: "create", rate: 20, timeUnit: "1s", duration: "40s", preAllocatedVUs: 10 },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
    "http_req_duration{scenario:readers}": ["p(95)<300"],
    "http_req_duration{scenario:creators}": ["p(95)<500"],
  },
};

export function setup() {
  const t = http.post(`${BASE}/v1/targets`, JSON.stringify({ domain: `seed-${Date.now()}.example.com` }), AUTH).json();
  http.post(`${BASE}/v1/targets/${t.id}/verify`, "{}", AUTH);
  return { targetId: t.id };
}

export function read(data) {
  const res = http.batch([
    ["GET", `${BASE}/v1/targets?limit=20`, null, AUTH],
    ["GET", `${BASE}/v1/targets/${data.targetId}`, null, AUTH],
    ["GET", `${BASE}/v1/targets/${data.targetId}/scans?limit=20`, null, AUTH],
  ]);
  for (const r of res) check(r, { "read 200": (x) => x.status === 200 });
  sleep(0.5); // think time
}

export function create() {
  const res = http.post(`${BASE}/v1/targets`, JSON.stringify({ domain: `k6-${__VU}-${__ITER}-${Date.now()}.example.com` }), AUTH);
  check(res, { "create 201": (r) => r.status === 201 });
}
