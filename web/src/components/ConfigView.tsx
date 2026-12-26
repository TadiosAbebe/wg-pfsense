import { useQuery } from "@tanstack/react-query";
import { api, keyPath, useWs } from "../api.ts";
import { Button, Loading, Notice, useAction } from "../ui.tsx";

/** QR code and download. Mounting this shows the private key, and the portal records that. */
export function ConfigView({ publicKey, name }: { publicKey: string; name: string }) {
  const { path } = useWs(), { busy, error, run } = useAction(), p = `${path}/peers/${keyPath(publicKey)}`;
  const qr = useQuery({ queryKey: ["qr", p], queryFn: () => api.text(`${p}/qr`), gcTime: 0, staleTime: Infinity, refetchOnWindowFocus: false });
  return (
    <div className="stack">
      {qr.isLoading && <Loading what="QR code" />}
      {qr.error && <Notice tone="error">{qr.error.message}</Notice>}
      {qr.data && <><img className="qr" alt={`QR code with the WireGuard config for ${name}`} src={`data:image/svg+xml,${encodeURIComponent(qr.data)}`} /><p className="hint">Scan it in the WireGuard app with Add tunnel, Scan from QR code. It contains the private key, so share it only with this peer's owner.</p></>}
      {error && <Notice tone="error">{error}</Notice>}
      <Button busy={busy} disabled={!qr.data} onClick={() => void run(() => api.download(`${p}/config`))}>Download config</Button>
    </div>
  );
}
