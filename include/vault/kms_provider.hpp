/*
    BlindVault — Zero-Knowledge RegTech Storage Gateway
    File: include/vault/kms_provider.hpp
    Purpose: Hardware Security Module (PKCS#11) and local software KMS abstraction
             for RFC 3394 key wrapping, domain-separated HMACs, and pepper derivation.
*/

#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

#include "at_rest_crypto.hpp"

namespace vault_kms {

// ----------------------------------------------------------------------------
// Abstract Key Management Security Boundary
// ----------------------------------------------------------------------------

/*!
    @brief Abstract KMS / HSM security boundary hiding the Master KEK from callers.
    @note When backed by `Pkcs11HsmProvider`, the Master KEK never enters `GatewayEngine`
          process memory; all RFC 3394 wraps/unwraps and domain-separated HMACs execute
          inside the HSM boundary.
*/
class KeyManagementProvider {
public:
    virtual ~KeyManagementProvider() = default;

    /*!
        @brief Wraps a 32-byte DEK inside the HSM/KMS using RFC 3394 AES Key Wrap.
        @param dek Transient 256-bit Data Encryption Key to wrap.
        @return 80-character lowercase hex string encoding the 40-byte wrapped key.
    */
    [[nodiscard]] virtual std::string wrap_dek_hex(const vault_crypto::SecretKey& dek) const = 0;

    /*!
        @brief Unwraps an 80-character RFC 3394 hex DEK inside the HSM/KMS.
        @param wrapped_hex 80-character hex-encoded wrapped DEK.
        @return Transient unwrapped `SecretKey`.
        @throws std::runtime_error If integrity verification fails or the HSM rejects the operation.
    */
    [[nodiscard]] virtual vault_crypto::SecretKey unwrap_dek_hex(const std::string& wrapped_hex) const = 0;

    //! Computes domain-separated HMAC-SHA256 over the canonical metadata index body
    [[nodiscard]] virtual std::string hmac_index_hex(std::string_view canonical_index_body) const = 0;
    //! Computes domain-separated HMAC-SHA256 over a canonical audit log entry
    [[nodiscard]] virtual std::string hmac_audit_hex(std::string_view canonical_audit_body) const = 0;
    //! Derives a deterministic 256-bit tokenizer HMAC pepper from KMS/HSM key material
    [[nodiscard]] virtual std::array<uint8_t, 32> derive_tokenizer_pepper() const = 0;
    //! Returns true if in-application Master KEK rotation is supported by this provider
    [[nodiscard]] virtual bool can_rotate_master_kek_in_app() const = 0;
    //! Rotates the Master KEK to `new_master_kek` (software providers only; throws on HSM)
    virtual void rotate_master_kek(const vault_crypto::SecretKey& new_master_kek) = 0;

    //! Returns a human-readable description of the active KMS/HSM backend
    [[nodiscard]] virtual std::string backend_description() const = 0;
};

// ----------------------------------------------------------------------------
// Local Software KMS Fallback Provider
// ----------------------------------------------------------------------------

/*!
    @brief Local software KMS provider for development, laptops, and CI without a PKCS#11 HSM.
    @note Persists the Master KEK in a `0600` file on disk and derives separate subkeys for
          index HMAC, audit HMAC, and tokenizer peppering.
*/
class LocalSoftwareKmsProvider final : public KeyManagementProvider {
public:
    //! Loads an existing `0600` Master KEK from `kek_path` or generates and persists a new one
    explicit LocalSoftwareKmsProvider(const std::filesystem::path& kek_path);

    //! Wraps `dek` under `master_kek_` via RFC 3394 AES-256 Key Wrap
    [[nodiscard]] std::string wrap_dek_hex(const vault_crypto::SecretKey& dek) const override;
    //! Unwraps `wrapped_hex` under `master_kek_` via RFC 3394 AES-256 Key Unwrap
    [[nodiscard]] vault_crypto::SecretKey unwrap_dek_hex(const std::string& wrapped_hex) const override;
    //! Computes HMAC-SHA256 over `body` using the derived `index_key_`
    [[nodiscard]] std::string hmac_index_hex(std::string_view body) const override;
    //! Computes HMAC-SHA256 over `body` using the derived `audit_key_`
    [[nodiscard]] std::string hmac_audit_hex(std::string_view body) const override;
    //! Returns the 32-byte tokenizer pepper derived from `master_kek_`
    [[nodiscard]] std::array<uint8_t, 32> derive_tokenizer_pepper() const override;
    //! Always returns true; software KMS supports in-process Master KEK rotation
    [[nodiscard]] bool can_rotate_master_kek_in_app() const override { return true; }
    //! Atomically persists `new_master_kek` (`0600`) and re-derives all subkeys under lock
    void rotate_master_kek(const vault_crypto::SecretKey& new_master_kek) override;
    //! Describes this local software KMS provider and its key file path
    [[nodiscard]] std::string backend_description() const override;

private:
    //! Reads the Master KEK from `kek_path` or creates a new `0600` key file if absent
    static vault_crypto::SecretKey load_or_create_kek(const std::filesystem::path& kek_path);

    mutable std::mutex mutex_;          //!< Synchronizes key reads and in-app KEK rotation
    vault_crypto::SecretKey master_kek_; //!< Master Key Encryption Key (move-only RAII)
    vault_crypto::SecretKey index_key_;  //!< Derived HMAC key for `MetadataIndex` authentication
    vault_crypto::SecretKey audit_key_;  //!< Derived HMAC key for audit hash-chain authentication
    vault_crypto::SecretKey pepper_;     //!< Derived 256-bit key material for tokenizer peppering
    std::filesystem::path kek_path_;     //!< Filesystem path to the `0600` persisted KEK file
};

#ifndef _WIN32
// ----------------------------------------------------------------------------
// Minimal Self-Contained PKCS#11 v2.40 ABI Definitions
// ----------------------------------------------------------------------------

/*!
    @brief Minimal PKCS#11 v2.40 C ABI types, constants, and function table layout.
    @note Avoids external PKCS#11 SDK header dependencies when dynamically loading
          `SoftHSMv2`, AWS CloudHSM, Thales Luna, or Utimaco modules via `dlopen()`.
*/
namespace pkcs11_abi {
    using CK_ULONG         = unsigned long; //!< PKCS#11 unsigned long integer
    using CK_RV            = CK_ULONG;      //!< PKCS#11 function return value
    using CK_SLOT_ID       = CK_ULONG;      //!< PKCS#11 slot identifier
    using CK_SESSION_HANDLE= CK_ULONG;      //!< PKCS#11 open session handle
    using CK_OBJECT_HANDLE = CK_ULONG;      //!< PKCS#11 token object handle
    using CK_FLAGS         = CK_ULONG;      //!< PKCS#11 bitmask flags
    using CK_USER_TYPE     = CK_ULONG;      //!< PKCS#11 login user type
    using CK_MECHANISM_TYPE= CK_ULONG;      //!< PKCS#11 cryptographic mechanism identifier
    using CK_ATTRIBUTE_TYPE= CK_ULONG;      //!< PKCS#11 object attribute type
    using CK_BYTE          = unsigned char; //!< PKCS#11 raw byte
    using CK_UTF8CHAR      = unsigned char; //!< PKCS#11 UTF-8 character byte
    using CK_BBOOL         = unsigned char; //!< PKCS#11 boolean byte (`0` = false, `1` = true)

    constexpr CK_RV CKR_OK                        = 0x00000000UL; //!< Operation succeeded
    constexpr CK_RV CKR_USER_ALREADY_LOGGED_IN    = 0x00000100UL; //!< Session already authenticated
    constexpr CK_RV CKR_CRYPTOKI_ALREADY_INITIALIZED = 0x00000191UL; //!< Cryptoki library already initialized
    constexpr CK_FLAGS CKF_SERIAL_SESSION         = 0x00000004UL; //!< Required legacy serial session flag
    constexpr CK_FLAGS CKF_RW_SESSION             = 0x00000002UL; //!< Read-write session flag
    constexpr CK_USER_TYPE CKU_USER               = 1UL;          //!< Normal HSM user role
    constexpr CK_MECHANISM_TYPE CKM_AES_KEY_WRAP  = 0x00002109UL; //!< RFC 3394 AES Key Wrap mechanism
    constexpr CK_MECHANISM_TYPE CKM_SHA256_HMAC   = 0x00000251UL; //!< HMAC-SHA256 signing mechanism
    constexpr CK_ATTRIBUTE_TYPE CKA_CLASS         = 0x00000000UL; //!< Object class attribute
    constexpr CK_ATTRIBUTE_TYPE CKA_TOKEN         = 0x00000001UL; //!< Persistent token object flag
    constexpr CK_ATTRIBUTE_TYPE CKA_KEY_TYPE      = 0x00000100UL; //!< Key algorithm type attribute
    constexpr CK_ATTRIBUTE_TYPE CKA_SENSITIVE     = 0x00000103UL; //!< Sensitive key flag
    constexpr CK_ATTRIBUTE_TYPE CKA_LABEL         = 0x00000003UL; //!< Human-readable object label
    constexpr CK_ATTRIBUTE_TYPE CKA_VALUE         = 0x00000011UL; //!< Raw key value attribute
    constexpr CK_ATTRIBUTE_TYPE CKA_VALUE_LEN     = 0x00000161UL; //!< Key length in bytes attribute
    constexpr CK_ATTRIBUTE_TYPE CKA_EXTRACTABLE   = 0x00000162UL; //!< Whether key material may be exported
    constexpr CK_ULONG CKO_SECRET_KEY             = 0x00000004UL; //!< Symmetric secret key object class
    constexpr CK_ULONG CKK_AES                    = 0x0000001FUL; //!< AES key type
    constexpr CK_ULONG CKK_GENERIC_SECRET         = 0x00000010UL; //!< Generic secret (HMAC) key type

    //! PKCS#11 mechanism descriptor passed to `C_SignInit`, `C_WrapKey`, and `C_UnwrapKey`
    struct CK_MECHANISM {
        CK_MECHANISM_TYPE mechanism; //!< Mechanism identifier (e.g., `CKM_AES_KEY_WRAP`)
        void* pParameter;            //!< Optional mechanism parameter pointer
        CK_ULONG ulParameterLen;     //!< Length of parameter buffer in bytes
    };

    //! PKCS#11 object attribute template entry
    struct CK_ATTRIBUTE {
        CK_ATTRIBUTE_TYPE type; //!< Attribute identifier (e.g., `CKA_LABEL`)
        void* pValue;           //!< Pointer to attribute value buffer
        CK_ULONG ulValueLen;    //!< Length of value buffer in bytes
    };

    //! PKCS#11 v2.40 Cryptoki function dispatch table returned by `C_GetFunctionList`
    struct CK_FUNCTION_LIST {
        unsigned char version[2]; //!< Cryptoki major/minor version
        CK_RV (*C_Initialize)(void*);
        CK_RV (*C_Finalize)(void*);
        void* C_GetInfo;
        void* C_GetFunctionList;
        CK_RV (*C_GetSlotList)(CK_BBOOL, CK_SLOT_ID*, CK_ULONG*);
        void* C_GetSlotInfo;
        void* C_GetTokenInfo;
        void* C_GetMechanismList;
        void* C_GetMechanismInfo;
        void* C_InitToken;
        void* C_InitPIN;
        void* C_SetPIN;
        CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
        CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
        void* C_CloseAllSessions;
        void* C_GetSessionInfo;
        void* C_GetOperationState;
        void* C_SetOperationState;
        CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR*, CK_ULONG);
        CK_RV (*C_Logout)(CK_SESSION_HANDLE);
        CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
        void* C_CopyObject;
        CK_RV (*C_DestroyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
        void* C_GetObjectSize;
        CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
        void* C_SetAttributeValue;
        CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
        CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE*, CK_ULONG, CK_ULONG*);
        CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
        void* C_EncryptInit;
        void* C_Encrypt;
        void* C_EncryptUpdate;
        void* C_EncryptFinal;
        void* C_DecryptInit;
        void* C_Decrypt;
        void* C_DecryptUpdate;
        void* C_DecryptFinal;
        void* C_DigestInit;
        void* C_Digest;
        void* C_DigestUpdate;
        void* C_DigestKey;
        void* C_DigestFinal;
        CK_RV (*C_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
        CK_RV (*C_Sign)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
        void* C_SignUpdate;
        void* C_SignFinal;
        void* C_SignRecoverInit;
        void* C_SignRecover;
        void* C_VerifyInit;
        void* C_Verify;
        void* C_VerifyUpdate;
        void* C_VerifyFinal;
        void* C_VerifyRecoverInit;
        void* C_VerifyRecover;
        void* C_DigestEncryptUpdate;
        void* C_DecryptDigestUpdate;
        void* C_SignEncryptUpdate;
        void* C_DecryptVerifyUpdate;
        void* C_GenerateKey;
        void* C_GenerateKeyPair;
        CK_RV (*C_WrapKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE, CK_BYTE*, CK_ULONG*);
        CK_RV (*C_UnwrapKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE, CK_BYTE*, CK_ULONG, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
    };
} // namespace pkcs11_abi

// ----------------------------------------------------------------------------
// PKCS#11 Hardware Security Module Provider
// ----------------------------------------------------------------------------

/*!
    @brief Hardware HSM provider via PKCS#11 (SoftHSMv2, AWS CloudHSM, Thales Luna, Utimaco).
    @note Master KEK, Index HMAC key, and Audit HMAC key live strictly inside HSM hardware
          (`CKA_EXTRACTABLE = FALSE`). Zero Master KEK bytes ever enter BlindVault process memory.
*/
class Pkcs11HsmProvider final : public KeyManagementProvider {
public:
    /*!
        @brief Dynamically loads a PKCS#11 shared library, opens a session, and resolves key handles.
        @param module_path Filesystem path to the PKCS#11 `.so` module.
        @param user_pin    HSM user PIN for `C_Login(CKU_USER)`.
        @param kek_label   HSM object label for the AES Master KEK.
        @param index_label HSM object label for the Index HMAC secret key.
        @param audit_label HSM object label for the Audit HMAC secret key.
        @throws std::runtime_error If module loading, login, or required key lookup fails.
    */
    Pkcs11HsmProvider(const std::string& module_path,
                      const std::string& user_pin,
                      const std::string& kek_label   = "blindvault-master-kek",
                      const std::string& index_label = "blindvault-index-hmac",
                      const std::string& audit_label = "blindvault-audit-hmac");

    //! Logs out, closes the PKCS#11 session, finalizes Cryptoki if owned, and unloads the module
    ~Pkcs11HsmProvider() override;

    Pkcs11HsmProvider(const Pkcs11HsmProvider&) = delete;
    Pkcs11HsmProvider& operator=(const Pkcs11HsmProvider&) = delete;

    //! Wraps `dek` inside the HSM via `C_WrapKey(CKM_AES_KEY_WRAP)`
    [[nodiscard]] std::string wrap_dek_hex(const vault_crypto::SecretKey& dek) const override;
    //! Unwraps `wrapped_hex` inside the HSM via `C_UnwrapKey(CKM_AES_KEY_WRAP)`
    [[nodiscard]] vault_crypto::SecretKey unwrap_dek_hex(const std::string& wrapped_hex) const override;
    //! Computes index HMAC-SHA256 inside the HSM using `index_handle_`
    [[nodiscard]] std::string hmac_index_hex(std::string_view body) const override;
    //! Computes audit HMAC-SHA256 inside the HSM using `audit_handle_`
    [[nodiscard]] std::string hmac_audit_hex(std::string_view body) const override;
    //! Derives the 32-byte tokenizer pepper via an HSM-side HMAC over a fixed domain label
    [[nodiscard]] std::array<uint8_t, 32> derive_tokenizer_pepper() const override;
    //! Returns false; HSM Master KEK rotation must be performed by HSM administrators
    [[nodiscard]] bool can_rotate_master_kek_in_app() const override { return false; }
    //! Always throws; in-app rotation of a hardware-resident Master KEK is prohibited
    void rotate_master_kek(const vault_crypto::SecretKey&) override;
    //! Describes this PKCS#11 HSM provider and its loaded module path
    [[nodiscard]] std::string backend_description() const override;

    //! Verifies Master KEK inside HSM reports `CKA_EXTRACTABLE=FALSE` and refuses raw key export
    [[nodiscard]] bool is_master_kek_non_extractable() const;

private:
    //! Locates a token secret key object handle by `CKA_LABEL`
    [[nodiscard]] pkcs11_abi::CK_OBJECT_HANDLE find_key_by_label(const std::string& label) const;
    //! Executes `CKM_SHA256_HMAC` inside the HSM under `key_handle` and returns 64-char hex
    [[nodiscard]] std::string sign_hmac_in_hsm(pkcs11_abi::CK_OBJECT_HANDLE key_handle, std::string_view body) const;

    std::string module_path_;                            //!< Path to the loaded PKCS#11 shared library
    mutable std::mutex pkcs11_mutex_;                    //!< Serializes Cryptoki session calls
    void* dl_handle_ = nullptr;                          //!< `dlopen()` handle for the PKCS#11 module
    pkcs11_abi::CK_FUNCTION_LIST* fn_ = nullptr;         //!< Cryptoki dispatch function table
    pkcs11_abi::CK_SESSION_HANDLE session_ = 0;          //!< Active PKCS#11 session handle
    pkcs11_abi::CK_OBJECT_HANDLE kek_handle_ = 0;        //!< HSM handle for the non-extractable Master KEK
    pkcs11_abi::CK_OBJECT_HANDLE index_handle_ = 0;      //!< HSM handle for the Index HMAC key
    pkcs11_abi::CK_OBJECT_HANDLE audit_handle_ = 0;      //!< HSM handle for the Audit HMAC key
    bool initialized_ = false;                           //!< True once the session and handles are ready
    bool we_initialized_ = false;                        //!< True if this instance called `C_Initialize()`
    bool we_logged_in_ = false;                          //!< True if this instance called `C_Login()`
};
#endif

// ----------------------------------------------------------------------------
// Default KMS Provider Factory
// ----------------------------------------------------------------------------

/*!
    @brief Selects and constructs the active `KeyManagementProvider`.
    @param state_dir Gateway state directory used for local KEK storage when no HSM is configured.
    @return `Pkcs11HsmProvider` if `BLINDVAULT_PKCS11_MODULE` is set, otherwise `LocalSoftwareKmsProvider`.
*/
std::shared_ptr<KeyManagementProvider> create_default_kms(const std::filesystem::path& state_dir);

} // namespace vault_kms
