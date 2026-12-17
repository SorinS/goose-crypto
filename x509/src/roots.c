/* x509/src/roots.c: what x509.pool's system roots need from the platform:
   where the system keeps them in a store rather than a file (on Windows,
   the Root store, read through crypt32), and how a list of paths is
   separated. It is C because Goose's extern blocks bind their libraries as
   a program starts, so a program that could reach crypt32 would not start
   on Linux or macOS, which have none (there the store is a stub), and
   because Goose has no compile-time test of the platform. A separately
   compiled source does not see the runtime's types, so sl_u8 is spelled
   here as the runtime spells it (as in bignum/src/cpu.c). */
#include <stdint.h>
#include <string.h>

typedef struct { uint8_t *data; int64_t len; } sl_u8;

int64_t gsx_win_roots(sl_u8 out);
uint8_t gsx_list_sep(void);

/* The separator of a list of paths ($SSL_CERT_DIR), as PATH's: ';' on
   Windows, where ':' is part of a drive letter, ':' elsewhere. */
uint8_t gsx_list_sep(void) {
#ifdef _WIN32
    return ';';
#else
    return ':';
#endif
}

#ifdef _WIN32
#include <stdlib.h>
#include <windows.h>
#include <wincrypt.h>

/* A system store of the current user or of the machine, read only; NULL
   where it does not exist. */
static HCERTSTORE gsx_store(DWORD where, const wchar_t *name) {
    return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                         where | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, name);
}

/* Whether store s (none: NULL) holds c. */
static int gsx_holds(HCERTSTORE s, PCCERT_CONTEXT c) {
    PCCERT_CONTEXT d;
    if (!s) return 0;
    d = CertFindCertificateInStore(s, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_EXISTING,
                                   c, NULL);
    if (d) CertFreeCertificateContext(d);
    return d != NULL;
}

/* Whether the store lets c anchor TLS: no "enhanced key usage" property
   (every use), or one naming server or client authentication. A property
   with no usages at all disables the certificate. */
static int gsx_tls_use(PCCERT_CONTEXT c) {
    DWORD n = 0, i;
    CERT_ENHKEY_USAGE *u;
    int ok = 0;
    if (!CertGetEnhancedKeyUsage(c, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, NULL, &n))
        return GetLastError() == (DWORD)CRYPT_E_NOT_FOUND;
    u = (CERT_ENHKEY_USAGE *)malloc(n);
    if (!u) return 0;
    SetLastError(0);
    if (CertGetEnhancedKeyUsage(c, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, u, &n)) {
        if (u->cUsageIdentifier == 0) ok = GetLastError() == (DWORD)CRYPT_E_NOT_FOUND;
        for (i = 0; i < u->cUsageIdentifier; i++)
            if (!strcmp(u->rgpszUsageIdentifier[i], szOID_PKIX_KP_SERVER_AUTH) ||
                !strcmp(u->rgpszUsageIdentifier[i], szOID_PKIX_KP_CLIENT_AUTH))
                ok = 1;
    }
    free(u);
    return ok;
}

/* The current user's Root store, which takes in the machine's, without
   what the user's or the machine's Disallowed store holds or what the
   store does not let anchor TLS: the certificates' DER back to back in
   out, as far as out holds them, and the bytes all of them take (so out
   holds them all when that is at most out.len); 0 without a Root store. */
int64_t gsx_win_roots(sl_u8 out) {
    HCERTSTORE root = gsx_store(CERT_SYSTEM_STORE_CURRENT_USER, L"ROOT");
    HCERTSTORE bad_user = gsx_store(CERT_SYSTEM_STORE_CURRENT_USER, L"Disallowed");
    HCERTSTORE bad_machine = gsx_store(CERT_SYSTEM_STORE_LOCAL_MACHINE, L"Disallowed");
    PCCERT_CONTEXT c = NULL;
    int64_t n = 0;
    if (root) {
        /* Each call frees the context it is given, the last one included. */
        while ((c = CertEnumCertificatesInStore(root, c)) != NULL) {
            if (!(c->dwCertEncodingType & X509_ASN_ENCODING)) continue;
            if (gsx_holds(bad_user, c) || gsx_holds(bad_machine, c) || !gsx_tls_use(c)) continue;
            if (n + (int64_t)c->cbCertEncoded <= out.len)
                memcpy(out.data + n, c->pbCertEncoded, c->cbCertEncoded);
            n += c->cbCertEncoded;
        }
        CertCloseStore(root, 0);
    }
    if (bad_user) CertCloseStore(bad_user, 0);
    if (bad_machine) CertCloseStore(bad_machine, 0);
    return n;
}
#else
int64_t gsx_win_roots(sl_u8 out) {
    (void)out;
    return 0;
}
#endif
