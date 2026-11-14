import { cancelActiveScan, getActiveScan } from '@/lib/services/ActiveScanService';

/** The scan that is running now and how far it has got, or `{ scan: null }`. */
export function GET(): Response {
  return Response.json({ scan: getActiveScan() }, { headers: { 'Cache-Control': 'no-store' } });
}

/**
 * Cancels the running scan. This is a route and not a Server Action because
 * Server Actions from one client run one after another: a cancel action would
 * wait in line behind the very scan it is meant to stop.
 */
export function DELETE(): Response {
  return new Response(null, { status: cancelActiveScan() ? 204 : 404 });
}
