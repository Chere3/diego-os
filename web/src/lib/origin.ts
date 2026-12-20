// Where the API comes from. On zephyr (the page served by diego-os-api) it is the same origin: "". In the Mac app
// (`npm run build:mac`, docs/diego-os/16-mac-app.md) the code lives on the Mac and only the data comes from zephyr:
// VITE_DIEGO_OS_ORIGIN, zephyr's origin on the tailnet (web/vite.config.ts, MAC_API_ORIGIN). Set at build time, never at runtime.
export const API_ORIGIN: string = (import.meta.env.VITE_DIEGO_OS_ORIGIN as string | undefined) ?? "";
export const IS_MAC_APP = API_ORIGIN !== "";
