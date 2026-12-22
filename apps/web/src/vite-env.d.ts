/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_HARNESS_URL?: string;
  readonly VITE_HARNESS_API_URL?: string;
  readonly VITE_CONTROL_PLANE_URL?: string;
  readonly VITE_DEMO_MODE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
