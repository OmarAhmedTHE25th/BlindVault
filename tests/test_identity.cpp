/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: tests/test_identity.cpp
    Purpose: Unit tests for self-signed X.509 peer identity generation,
             passphrase-encrypted private keys, fingerprints, and file permissions.
*/
#include <gtest/gtest.h>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include "identity.hpp"
#include "trust_store.hpp"

namespace {
    //! Scoped temporary directory that cleans itself up when destroyed.
    class TempDir {
    public:
        TempDir() {
            std::random_device rd;
            path_ = std::filesystem::temp_directory_path() / ("p2p_ident_" + std::to_string(rd()) + std::to_string(rd()));
            std::filesystem::create_directories(path_);
        }
        ~TempDir() { std::error_code ec; std::filesystem::remove_all(path_, ec); }
        //! Return the path of a named file inside this temporary directory.
        [[nodiscard]] std::filesystem::path file(const std::string& name) const { return path_ / name; }
    private:
        std::filesystem::path path_; //!< Root path of the temporary identity workspace.
    };

    using CertPtr = std::unique_ptr<X509, decltype(&X509_free)>;
    using KeyPtr  = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

    //! Parse a PEM-encoded X.509 certificate from disk, returning nullptr on error.
    CertPtr load_cert(const std::filesystem::path& path) {
        try {
            const std::string pem = identity::detail::read_file(path);
            identity::detail::BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
            return {PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), &X509_free};
        } catch (...) {
            return {nullptr, &X509_free};
        }
    }

    //! Parse a PEM-encoded private key from disk using an optional passphrase, returning nullptr on error.
    KeyPtr load_key(const std::filesystem::path& path, const std::string& pass = "") {
        try {
            const std::string pem = identity::detail::read_file(path);
            identity::detail::BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
            // always a non-null pointer, so OpenSSL never tries to prompt on the console
            return {PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, const_cast<char*>(pass.c_str())),
                          &EVP_PKEY_free};
        } catch (...) {
            return {nullptr, &EVP_PKEY_free};
        }

    }

    //
    // Private Key Loading & Passphrase Protection
    //

    //! Verify that private_key_loads accepts only the matching passphrase for an encrypted key.
    TEST(Identity, PrivateKeyLoadsChecksThePassphrase) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice", "supersecret");
        EXPECT_FALSE(identity::private_key_loads(dir.file("id.key"), ""));
        EXPECT_FALSE(identity::private_key_loads(dir.file("id.key"), "wrongpass"));
        EXPECT_TRUE(identity::private_key_loads(dir.file("id.key"), "supersecret"));
    }

    //! Verify that an unencrypted private key loads cleanly with an empty passphrase.
    TEST(Identity, UnencryptedKeyLoadsWithEmptyPassphrase) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice");
        EXPECT_TRUE(identity::private_key_loads(dir.file("id.key"), ""));
    }

    //! Verify that private_key_loads returns false for missing or malformed key files.
    TEST(Identity, PrivateKeyLoadsIsFalseForMissingOrJunkFile) {
        TempDir dir;
        EXPECT_FALSE(identity::private_key_loads(dir.file("missing.key"), ""));
        std::ofstream(dir.file("junk.key")) << "not a key\n";
        EXPECT_FALSE(identity::private_key_loads(dir.file("junk.key"), ""));
    }

    //! Verify that generating with overwrite=true replaces both files and leaves no temporary artifacts.
    TEST(Identity, OverwriteReplacesBothFilesAndLeavesNoTmp) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice");
        const std::string before = identity::fingerprint_of_file(dir.file("id.crt"));
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice", "", /*overwrite=*/true);
        EXPECT_NE(identity::fingerprint_of_file(dir.file("id.crt")), before);
        EXPECT_FALSE(std::filesystem::exists(dir.file("id.crt.tmp")));
        EXPECT_FALSE(std::filesystem::exists(dir.file("id.key.tmp")));
    }

    //! Verify that OpenSSL refuses an encrypted key without the right passphrase and matches the cert when unlocked.
    TEST(Identity, EncryptedKeyRequiresPassphraseToLoad) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice", "supersecret");

        // Loading without password fails
        auto key_no_pass = load_key(dir.file("id.key"), "");
        EXPECT_FALSE(key_no_pass);

        // Loading with wrong password fails
        auto key_wrong_pass = load_key(dir.file("id.key"), "wrongpass");
        EXPECT_FALSE(key_wrong_pass);

        // Loading with correct password succeeds and matches certificate
        auto key_correct = load_key(dir.file("id.key"), "supersecret");
        ASSERT_TRUE(key_correct);
        auto cert = load_cert(dir.file("id.crt"));
        ASSERT_TRUE(cert);
        EXPECT_EQ(X509_check_private_key(cert.get(), key_correct.get()), 1);
    }

    //
    // Certificate Generation, Properties & Fingerprints
    //

    //! Verify that identity::generate creates non-empty cert and key files with no leftover .tmp files.
    TEST(Identity, GeneratesKeyAndCertificateFiles) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice");
        EXPECT_TRUE(std::filesystem::exists(dir.file("id.crt")));
        EXPECT_TRUE(std::filesystem::exists(dir.file("id.key")));
        EXPECT_GT(std::filesystem::file_size(dir.file("id.crt")), 0u);
        EXPECT_GT(std::filesystem::file_size(dir.file("id.key")), 0u);
        auto cert_tmp = dir.file("id.crt");
        auto key_tmp = dir.file("id.key");
        cert_tmp += ".tmp";
        key_tmp += ".tmp";
        EXPECT_FALSE(std::filesystem::exists(cert_tmp));
        EXPECT_FALSE(std::filesystem::exists(key_tmp));
    }

    //! Verify that the generated certificate is self-signed, matches its private key, and has identical subject and issuer.
    TEST(Identity, CertificateIsSelfSignedAndMatchesTheKey) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice");
        auto cert = load_cert(dir.file("id.crt"));
        auto key = load_key(dir.file("id.key"));
        ASSERT_TRUE(cert);
        ASSERT_TRUE(key);
        EXPECT_EQ(X509_verify(cert.get(), X509_get0_pubkey(cert.get())), 1);     // signed by its own key
        EXPECT_EQ(X509_check_private_key(cert.get(), key.get()), 1);              // key belongs to this cert
        EXPECT_EQ(X509_NAME_cmp(X509_get_subject_name(cert.get()), X509_get_issuer_name(cert.get())), 0);
    }

    //! Verify that the generated certificate embeds the requested CN and is valid at the current time.
    TEST(Identity, CertificateCarriesTheGivenNameAndIsValidNow) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice-laptop");
        auto cert = load_cert(dir.file("id.crt"));
        ASSERT_TRUE(cert);
        char cn[65] = {};
        X509_NAME_get_text_by_NID(X509_get_subject_name(cert.get()), NID_commonName, cn, sizeof(cn));
        EXPECT_STREQ(cn, "alice-laptop");
        EXPECT_LT(X509_cmp_current_time(X509_get0_notBefore(cert.get())), 0);     // already valid
        EXPECT_GT(X509_cmp_current_time(X509_get0_notAfter(cert.get())), 0);      // not expired
    }

    //! Verify that certificate fingerprints are 64 lowercase hex characters and stable across reads.
    TEST(Identity, FingerprintIs64LowercaseHexAndStable) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice");
        const std::string first = identity::fingerprint_of_file(dir.file("id.crt"));
        EXPECT_EQ(first.size(), 64u);
        EXPECT_EQ(trust::normalize_fingerprint(first), first);                    // already normalized form
        EXPECT_EQ(identity::fingerprint_of_file(dir.file("id.crt")), first);
    }

    //! Verify that two separately generated identities produce distinct fingerprints even with the same CN.
    TEST(Identity, TwoIdentitiesNeverShareAFingerprint) {
        TempDir dir;
        identity::generate(dir.file("a.crt"), dir.file("a.key"), "same-name");
        identity::generate(dir.file("b.crt"), dir.file("b.key"), "same-name");
        EXPECT_NE(identity::fingerprint_of_file(dir.file("a.crt")), identity::fingerprint_of_file(dir.file("b.crt")));
    }

    //
    // Safety Guards, Permissions & Error Handling
    //

    //! Verify that identity::generate refuses to overwrite existing files unless overwrite=true is explicitly passed.
    TEST(Identity, WontOverwriteAnExistingIdentityByAccident) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice");
        const std::string before = identity::fingerprint_of_file(dir.file("id.crt"));
        EXPECT_THROW(identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice"), std::runtime_error);
        EXPECT_EQ(identity::fingerprint_of_file(dir.file("id.crt")), before);     // untouched
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice", "",/*overwrite=*/true);
        EXPECT_NE(identity::fingerprint_of_file(dir.file("id.crt")), before);     // replaced on request
    }

    //! Verify that empty or overly long common names are rejected without leaving partial key files.
    TEST(Identity, RejectsBadNames) {
        TempDir dir;
        EXPECT_THROW(identity::generate(dir.file("id.crt"), dir.file("id.key"), ""), std::runtime_error);
        EXPECT_THROW(identity::generate(dir.file("id.crt"), dir.file("id.key"), std::string(65, 'a')), std::runtime_error);
        EXPECT_FALSE(std::filesystem::exists(dir.file("id.key")));                // nothing half-written
    }

#ifndef _WIN32
    //! Verify that a newly generated private key has no group or other permissions on POSIX.
    TEST(Identity, PrivateKeyIsReadableOnlyByItsOwner) {
        TempDir dir;
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice");
        const auto perms = std::filesystem::status(dir.file("id.key")).permissions();
        using P = std::filesystem::perms;
        EXPECT_EQ(perms & (P::group_all | P::others_all), P::none);
    }

    //! Verify that overwriting a world-readable key file restores owner-only permissions on POSIX.
    TEST(Identity, KeyStaysPrivateEvenWhenReplacingALooseFile) {
        TempDir dir;
        {   // an old key file that anyone could read
            std::ofstream(dir.file("id.key")) << "old";
            std::filesystem::permissions(dir.file("id.key"), std::filesystem::perms::all);
        }
        identity::generate(dir.file("id.crt"), dir.file("id.key"), "alice","", /*overwrite=*/true);
        const auto perms = std::filesystem::status(dir.file("id.key")).permissions();
        using P = std::filesystem::perms;
        EXPECT_EQ(perms & (P::group_all | P::others_all), P::none);
    }
#endif

    //! Verify that fingerprint_of_file throws std::runtime_error on missing or corrupted certificate files.
    TEST(Identity, FingerprintOfMissingOrBrokenFileFails) {
        TempDir dir;
        EXPECT_THROW(identity::fingerprint_of_file(dir.file("missing.crt")), std::runtime_error);
        std::ofstream(dir.file("junk.crt")) << "this is not a certificate\n";
        EXPECT_THROW(identity::fingerprint_of_file(dir.file("junk.crt")), std::runtime_error);
    }
}