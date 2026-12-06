import type { ReactNode } from "react";
import { Link } from "react-router";
import { useTranslation } from "react-i18next";
import { useQuery } from "@tanstack/react-query";
import { ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "@/lib/api";
import type { CryptoInventory } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";
import { ErrorAlert, KV, LoadingRows, Section } from "@/components/common";
import { fmtNumber } from "@/lib/utils";

// Hybrid ML-KEM groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024).
export const isHybrid = (group: string) => group.includes("MLKEM");

function Groups({ groups }: { groups: string[] }) {
  return (
    <span className="flex flex-wrap gap-1.5">
      {groups.map((g) => (
        <Badge key={g} variant={isHybrid(g) ? "success" : "outline"} className="font-mono">{g}</Badge>
      ))}
    </span>
  );
}

function KeyExchange({ inv }: { inv: CryptoInventory }) {
  const { t } = useTranslation();
  const tls = inv.tls;
  if (tls.mode === "off") {
    return (
      <KV items={[
        [t("crypto.status"), <Badge variant="outline">{t("crypto.tlsOff")}</Badge>],
        ["", <p className="max-w-xl text-sm text-muted-foreground">{t("crypto.tlsOffText")}</p>],
      ]} />
    );
  }
  const effective = tls.effectiveKeyExchange ?? [];
  const missing = (tls.configuredKeyExchange ?? []).filter((g) => !effective.includes(g));
  // Only groups that were actually negotiated, most used first.
  const counts = Object.entries(tls.handshakesByKeyExchange ?? {})
    .filter(([, c]) => c > 0)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const total = counts.reduce((n, [, c]) => n + c, 0);
  const pq = counts.reduce((n, [g, c]) => n + (isHybrid(g) ? c : 0), 0);
  const pct = total ? Math.round((pq / total) * 100) : 0;
  return (
    <KV items={[
      [t("crypto.status"), tls.postQuantumKeyExchange
        ? <Badge variant="success"><ShieldCheck aria-hidden /> {t("crypto.pqActive")}</Badge>
        : <Badge variant="warning"><ShieldAlert aria-hidden /> {t("crypto.pqInactive")}</Badge>],
      [t("crypto.effectiveGroups"), effective.length ? <Groups groups={effective} /> : <span className="text-destructive">{t("crypto.noGroups")}</span>],
      ...(missing.length ? [[
        t("crypto.unavailableGroups"),
        <div className="grid gap-1.5"><Groups groups={missing} /><p className="max-w-xl text-sm text-warning">{t("crypto.unavailableText")}</p></div>,
      ] as [string, ReactNode]] : []),
      [t("crypto.fips"), inv.fips140 ? <Badge variant="info">{t("crypto.fipsOn")}</Badge> : <Badge variant="outline">{t("crypto.fipsOff")}</Badge>],
      [t("crypto.handshakes"), total === 0 ? <span className="text-muted-foreground">{t("crypto.noHandshakes")}</span> : (
        <div className="grid max-w-md gap-2">
          <p>{t("crypto.pqShare", { pq: fmtNumber(pq), total: fmtNumber(total), pct })}</p>
          <div
            role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={pct} aria-label={t("crypto.handshakes")}
            className="h-1.5 overflow-hidden rounded-full bg-secondary"
          >
            <div className="h-full rounded-full bg-success" style={{ width: `${pct}%` }} />
          </div>
          <ul className="grid gap-0.5 text-xs text-muted-foreground">
            {counts.map(([g, c]) => (
              <li key={g} className="flex justify-between gap-4"><span className="font-mono">{g}</span><span className="tabular">{fmtNumber(c)}</span></li>
            ))}
          </ul>
        </div>
      )],
    ]} />
  );
}

export function CryptoTab() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: ["system-crypto"], queryFn: () => api.get<CryptoInventory>("/system/crypto") });
  const inv = q.data;
  const certs = Object.entries(inv?.certificates.activeByKeyAlgorithm ?? {}).sort((a, b) => b[1] - a[1]);
  return (
    <Card><CardContent className="pt-6">
      <ErrorAlert error={q.error} onRetry={() => void q.refetch()} />
      <Section title={t("crypto.keyExchange")} description={t("crypto.keyExchangeText")}>
        {!inv ? <LoadingRows rows={4} /> : <KeyExchange inv={inv} />}
      </Section>
      <Section title={t("crypto.authorities")} description={t("crypto.authoritiesText")}>
        {!inv ? <LoadingRows rows={2} /> : (
          <div className="grid gap-4">
            <KV items={[[t("settings.keyProvider"), <Badge variant="outline">{inv.keyProvider}</Badge>]]} />
            <Table>
              <THead><TR>
                <TH>{t("crypto.name")}</TH><TH>{t("crypto.key")}</TH><TH>{t("crypto.signsWith")}</TH><TH>{t("crypto.postQuantum")}</TH>
              </TR></THead>
              <TBody>
                {inv.authorities.map((a) => (
                  <TR key={a.id} className={a.status !== "active" ? "opacity-70" : undefined}>
                    <TD>
                      <Link to={`/authorities/${a.id}`} className="font-medium hover:underline">{a.name}</Link>
                      {a.kind === "root" && <Badge variant="stamp" className="ml-2 text-ink">{t("authorities.root")}</Badge>}
                    </TD>
                    <TD><code className="font-mono text-[13px]">{a.keyAlgorithm}</code></TD>
                    <TD><code className="font-mono text-[13px]" title={t("crypto.signedWith", { alg: a.signedWith })}>{a.signsWith}</code></TD>
                    <TD>{a.postQuantum ? <Badge variant="success">{t("common.yes")}</Badge> : <Badge variant="outline">{t("common.no")}</Badge>}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          </div>
        )}
      </Section>
      <Section title={t("crypto.certificates")} description={t("crypto.certificatesText")}>
        {!inv ? <LoadingRows rows={2} /> : certs.length === 0 ? <p className="text-sm text-muted-foreground">{t("crypto.noCertificates")}</p> : (
          <KV items={certs.map(([alg, n]) => [<code className="font-mono text-[13px]">{alg}</code>, <span className="tabular">{fmtNumber(n)}</span>])} />
        )}
      </Section>
      <Section title={t("crypto.signatures")} description={t("crypto.signaturesText")}>
        {!inv ? <LoadingRows rows={1} /> : (
          <div className="grid max-w-xl gap-2">
            <div>{inv.postQuantumSignatures.supported
              ? <Badge variant="success">{t("crypto.supported")}</Badge>
              : <Badge variant="outline">{t("crypto.notSupported")}</Badge>}</div>
            {!inv.postQuantumSignatures.supported && <p className="text-sm text-muted-foreground text-pretty">{t("crypto.signaturesWhy")}</p>}
          </div>
        )}
      </Section>
    </CardContent></Card>
  );
}
