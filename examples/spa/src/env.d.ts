interface ImportMetaEnv {
  readonly VITE_SIGILEN_CLIENT_ID?: string;
  readonly VITE_SIGILEN_ISSUER?: string;
  readonly VITE_SIGILEN_RESOURCE?: string;
  readonly VITE_SIGILEN_SCOPE?: string;
  readonly VITE_SIGILEN_ORGANIZATION?: string;
  readonly VITE_SIGILEN_API?: string;
  readonly VITE_SIGILEN_DPOP?: string;
  readonly VITE_SIGILEN_PAR?: string;
  readonly VITE_SIGILEN_JARM?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
