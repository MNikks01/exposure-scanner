import { z } from "zod";

const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
/** A registrable-looking domain: two or more labels, lower case. */
export const DOMAIN = new RegExp(`^(?:${LABEL}\\.)+[a-z]{2,63}$`);
const SINGLE_LABEL = new RegExp(`^${LABEL}$`);
export const MAX_HOSTS = 10;

/**
 * allowPrivate (dev and CI only) also accepts single-label names, such as a Compose service. Hosts must be the domain
 * itself or under it, so a verified domain cannot be used to scan someone else's.
 */
export const newTarget = (allowPrivate: boolean) =>
  z
    .object({
      domain: z
        .string()
        .trim()
        .toLowerCase()
        .max(253)
        .refine((d) => DOMAIN.test(d) || (allowPrivate && SINGLE_LABEL.test(d)), "must be a domain name such as example.com"),
      /** Hosts to scan; defaults to the domain and www. */
      hosts: z.array(z.string().trim().toLowerCase().max(253)).min(1).max(MAX_HOSTS).optional(),
      intervalHours: z
        .number()
        .int()
        .min(1)
        .max(24 * 7)
        .default(24),
      /** HTTPS endpoint (a Slack incoming webhook works) told about new findings. */
      alertUrl: z.url().max(2_000).optional(),
    })
    .transform((t, ctx) => {
      const hosts = [...new Set(t.hosts ?? (SINGLE_LABEL.test(t.domain) ? [t.domain] : [t.domain, `www.${t.domain}`]))];
      for (const h of hosts)
        if (h !== t.domain && !(h.endsWith(`.${t.domain}`) && DOMAIN.test(h)))
          ctx.addIssue({ code: "custom", path: ["hosts"], message: `${h} is not under ${t.domain}` });
      return { ...t, hosts };
    });
export type NewTarget = z.output<ReturnType<typeof newTarget>>;

/** Where the ownership record goes: a TXT record on this name holding the target's token. */
export const verifyName = (domain: string) => `_exposure-scanner.${domain}`;
