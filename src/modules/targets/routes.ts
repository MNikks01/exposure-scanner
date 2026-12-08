import { Router, type RequestHandler } from "express";
import { IdParams, isUniqueViolation, PageQuery } from "../../lib/params.js";
import { assertSafeUrl, UnsafeUrlError } from "../alerts/webhook.js";
import type { ScanRepository } from "../scans/repository.js";
import type { TargetRepository } from "./repository.js";
import { newTarget, verifyName } from "./schemas.js";

export interface TargetRouteDeps {
  repo: TargetRepository;
  scans: ScanRepository;
  authenticate: RequestHandler;
  idempotency: RequestHandler;
  /** Per-key limit on manual scans and verification checks. */
  scanLimit: RequestHandler;
  resolveTxt(name: string): Promise<string[]>;
  allowPrivate: boolean;
  skipVerification: boolean;
}

/** Targets: a domain, its hosts and a schedule. Verification by DNS TXT record gates every scan. */
export function targetRoutes(d: TargetRouteDeps): Router {
  const router = Router();
  const Target = newTarget(d.allowPrivate);
  const owned = async (req: { params: unknown }, owner: number) => {
    const p = IdParams.safeParse(req.params);
    return p.success ? d.repo.get(owner, p.data.id) : undefined;
  };

  router.post("/v1/targets", d.authenticate, d.idempotency, async (req, res) => {
    const body = Target.parse(req.body);
    // Checked here and again at every delivery (the host may re-resolve to a private address later).
    if (body.alertUrl)
      try {
        await assertSafeUrl(body.alertUrl, d.allowPrivate);
      } catch (err) {
        if (err instanceof UnsafeUrlError) return void res.status(400).json({ error: err.message });
        throw err;
      }
    try {
      const target = await d.repo.create(res.locals.apiKeyId!, body);
      res.status(201).json({ ...target, verifyRecord: { type: "TXT", name: verifyName(target.domain), value: target.verifyToken } });
    } catch (err) {
      if (isUniqueViolation(err)) return void res.status(409).json({ error: "This domain is already a target" });
      throw err;
    }
  });

  router.get("/v1/targets", d.authenticate, async (req, res) => {
    const page = PageQuery.parse(req.query);
    res.json({ ...page, targets: await d.repo.list(res.locals.apiKeyId!, page) });
  });

  router.get("/v1/targets/:id", d.authenticate, async (req, res) => {
    const target = await owned(req, res.locals.apiKeyId!);
    if (!target) return void res.status(404).json({ error: "Not found" });
    res.json(target);
  });

  router.post("/v1/targets/:id/verify", d.authenticate, d.scanLimit, async (req, res) => {
    const owner = res.locals.apiKeyId!;
    const target = await owned(req, owner);
    if (!target) return void res.status(404).json({ error: "Not found" });
    if (!target.verified && !d.skipVerification) {
      const records = await d.resolveTxt(verifyName(target.domain));
      if (!records.includes(target.verifyToken))
        return void res.status(422).json({
          error: `TXT record ${verifyName(target.domain)} does not contain ${target.verifyToken} yet; DNS changes can take a few minutes`,
        });
    }
    res.json(await d.repo.markVerified(owner, target.id));
  });

  router.post("/v1/targets/:id/scans", d.authenticate, d.scanLimit, async (req, res) => {
    const target = await owned(req, res.locals.apiKeyId!);
    if (!target) return void res.status(404).json({ error: "Not found" });
    if (!target.verified) return void res.status(409).json({ error: "Verify ownership of the domain first" });
    const id = await d.scans.enqueueManual(target.id);
    if (id === undefined) return void res.status(409).json({ error: "A scan of this target is already queued or running" });
    res.status(202).json({ id, status: "queued" });
  });

  router.get("/v1/targets/:id/scans", d.authenticate, async (req, res) => {
    const target = await owned(req, res.locals.apiKeyId!);
    if (!target) return void res.status(404).json({ error: "Not found" });
    const page = PageQuery.parse(req.query);
    res.json({ ...page, scans: await d.scans.list(target.id, page) });
  });

  router.get("/v1/scans/:id", d.authenticate, async (req, res) => {
    const p = IdParams.safeParse(req.params);
    const scan = p.success ? await d.scans.get(res.locals.apiKeyId!, p.data.id) : undefined;
    if (!scan) return void res.status(404).json({ error: "Not found" });
    res.json(scan);
  });

  return router;
}
