interface ImportMetaEnv {
  readonly VITE_VERIFYX_CLIENT_ID?: string;
  readonly VITE_VERIFYX_ISSUER?: string;
  readonly VITE_VERIFYX_RESOURCE?: string;
  readonly VITE_VERIFYX_SCOPE?: string;
  readonly VITE_VERIFYX_API?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
