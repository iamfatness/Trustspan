using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Trustspan {
    public static class NtdsPersonalStore {
        private static readonly IntPtr SystemProvider = new IntPtr(10);
        private const uint Services = 0x00050000;
        private const uint OpenExisting = 0x00004000;
        private const uint ReadOnly = 0x00008000;
        private const int CryptNotFound = unchecked((int)0x80092004);
        private const uint KeyProviderInfo = 2;
        private const uint AddNew = 1;

        [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr cryptProvider, uint flags, string store);
        [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CertEnumCertificatesInStore(IntPtr store, IntPtr previous);
        [DllImport("crypt32.dll", ExactSpelling = true)]
        private static extern bool CertFreeCertificateContext(IntPtr certificate);
        [DllImport("crypt32.dll", ExactSpelling = true)]
        private static extern bool CertCloseStore(IntPtr store, uint flags);

        [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr certificate, uint disposition, IntPtr added);
        [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr CertDuplicateCertificateContext(IntPtr certificate);
        [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool CertDeleteCertificateFromStore(IntPtr certificate);
        [DllImport("crypt32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool CertGetCertificateContextProperty(IntPtr certificate, uint property, IntPtr data, ref uint size);

        private static IntPtr Open(bool writable) {
            IntPtr store = CertOpenStore(SystemProvider, 0, IntPtr.Zero,
                Services | OpenExisting | (writable ? 0 : ReadOnly), @"NTDS\My");
            if (store == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastPInvokeError());
            return store;
        }

        private static List<X509Certificate2> Enumerate(IntPtr store, int limit) {
            IntPtr current = IntPtr.Zero;
            var certificates = new List<X509Certificate2>();
            try {
                while (certificates.Count < limit) {
                    current = CertEnumCertificatesInStore(store, current);
                    if (current == IntPtr.Zero) {
                        int error = Marshal.GetLastPInvokeError();
                        if (error != CryptNotFound) throw new Win32Exception(error);
                        break;
                    }
                    certificates.Add(new X509Certificate2(current));
                }
                return certificates;
            } catch {
                certificates.ForEach(certificate => certificate.Dispose());
                throw;
            } finally {
                if (current != IntPtr.Zero) CertFreeCertificateContext(current);
            }
        }

        private static string Fingerprint(X509Certificate2 certificate) =>
            certificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();

        private static bool HasMachineKeyReference(X509Certificate2 certificate) {
            uint size = 0;
            return certificate.HasPrivateKey &&
                CertGetCertificateContextProperty(certificate.Handle, KeyProviderInfo, IntPtr.Zero, ref size) && size != 0;
        }

        public static string[] Read(int limit) {
            IntPtr store = Open(false);
            var certificates = new List<X509Certificate2>();
            try {
                certificates = Enumerate(store, limit);
                return certificates.Select(certificate => Convert.ToBase64String(certificate.RawData)).ToArray();
            } finally {
                certificates.ForEach(certificate => certificate.Dispose());
                CertCloseStore(store, 0);
            }
        }

        public static void Replace(string before, string after, X509Certificate2 replacement) {
            if (before == after || Fingerprint(replacement) != after || !HasMachineKeyReference(replacement))
                throw new InvalidOperationException("A certificate with the approved fingerprint and persistent key is required.");
            IntPtr store = Open(true);
            var certificates = new List<X509Certificate2>();
            try {
                certificates = Enumerate(store, 3);
                if (certificates.Count != 1 || Fingerprint(certificates[0]) != before)
                    throw new InvalidOperationException("The NTDS personal store changed before deployment.");
                if (!CertAddCertificateContextToStore(store, replacement.Handle, AddNew, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastPInvokeError());

                certificates.ForEach(certificate => certificate.Dispose());
                certificates.Clear();
                certificates = Enumerate(store, 3);
                if (certificates.Count != 2 || !certificates.Any(certificate => Fingerprint(certificate) == after &&
                    HasMachineKeyReference(certificate)))
                    throw new InvalidOperationException("The added certificate did not retain its private key association.");
                var predecessor = certificates.Single(certificate => Fingerprint(certificate) == before);
                IntPtr context = CertDuplicateCertificateContext(predecessor.Handle);
                if (context == IntPtr.Zero || !CertDeleteCertificateFromStore(context))
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
            } finally {
                certificates.ForEach(certificate => certificate.Dispose());
                CertCloseStore(store, 0);
            }
        }
    }
}
