// Runs before React and the charts (index.html loads it first and it is small): if the tab opens on Overview and
// there is already a token, its reads go out right away, in parallel with the rest of the JS. useApi takes them from
// the tab cache.
import { getToken, shared } from "@/lib/http";
import { loadOverviewCharts, overviewPrefetchPaths } from "@/views/overviewPaths";

const route = location.hash.replace(/^#\/?/, "").split("?")[0];
// "inicio" is the old Spanish hash; App.tsx rewrites it to #/overview.
if ((route === "" || route === "overview" || route === "inicio") && getToken()) {
  for (const path of overviewPrefetchPaths()) shared(path).catch(() => { /* Overview asks again and shows the error */ });
  loadOverviewCharts().catch(() => { /* Overview retries */ });
}
