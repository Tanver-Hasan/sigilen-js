interface ImportMetaEnv {
  readonly VITE_VERIFYX_CLIENT_ID?: string;
  readonly VITE_VERIFYX_ISSUER?: string;
  readonly VITE_VERIFYX_RESOURCE?: string;
  readonly VITE_VERIFYX_SCOPE?: string;
  readonly VITE_VERIFYX_ORGANIZATION?: string;
  readonly VITE_VERIFYX_API?: string;
  readonly VITE_VERIFYX_DPOP?: string;
  readonly VITE_VERIFYX_PAR?: string;
  readonly VITE_VERIFYX_JARM?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
