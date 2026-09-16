using Fido2NetLib.Exceptions;

namespace Fido2NetLib.Objects;

/// <summary>
/// CBOR Object Signing and Encryption RFC8152 https://tools.ietf.org/html/rfc8152
/// </summary>
public static class COSE
{
    /// <summary>
    /// COSE Algorithms https://www.iana.org/assignments/cose/cose.xhtml#algorithms
    /// </summary>
    public enum Algorithm
    {
        /// <summary>
        /// RSASSA-PKCS1-v1_5 w/ SHA-1
        /// </summary>
        RS1 = -65535,
        /// <summary>
        /// RSASSA-PKCS1-v1_5 w/ SHA-512
        /// </summary>
        RS512 = -259,
        /// <summary>
        /// RSASSA-PKCS1-v1_5 w/ SHA-384
        /// </summary>
        RS384 = -258,
        /// <summary>
        /// RSASSA-PKCS1-v1_5 w/ SHA-256
        /// </summary>
        RS256 = -257,
        /// <summary>
        /// RSASSA-PSS w/ SHA-512
        /// </summary>
        PS512 = -39,
        /// <summary>
        /// RSASSA-PSS w/ SHA-384
        /// </summary>
        PS384 = -38,
        /// <summary>
        /// RSASSA-PSS w/ SHA-256
        /// </summary>
        PS256 = -37,
        /// <summary>
        /// ECDSA w/ SHA-512
        /// </summary>
        ES512 = -36,
        /// <summary>
        /// ECDSA w/ SHA-384
        /// </summary>
        ES384 = -35,
        /// <summary>
        /// EdDSA
        /// </summary>
        EdDSA = -8,
        /// <summary>
        /// ECDSA w/ SHA-256
        /// </summary>
        ES256 = -7,
        /// <summary>
        /// ECDSA using secp256k1 curve and SHA-256
        /// </summary>
        ES256K = -47,
        /// <summary>
        /// ML-DSA-44 (FIPS 204, NIST level 2)
        /// </summary>
        ML_DSA_44 = -48,
        /// <summary>
        /// ML-DSA-65 (FIPS 204, NIST level 3)
        /// </summary>
        ML_DSA_65 = -49,
        /// <summary>
        /// ML-DSA-87 (FIPS 204, NIST level 5)
        /// </summary>
        ML_DSA_87 = -50,
        /// <summary> 
        /// ECDH ES w/ HKDF-256
        /// </summary>
        ECDHES_HKDF256 = -25
    }
    /// <summary>
    /// COSE Key Common Parameters https://www.iana.org/assignments/cose/cose.xhtml#key-common-parameters
    /// </summary>
    public enum KeyCommonParameter
    {
        /// <summary>
        /// This value is reserved
        /// </summary>
        Reserved = 0,
        /// <summary>
        /// Identification of the key type
        /// </summary>
        KeyType = 1,
        /// <summary>
        /// Key identification value - match to kid in message
        /// </summary>
        KeyId = 2,
        /// <summary>
        /// Key usage restriction to this algorithm
        /// </summary>
        Alg = 3,
        /// <summary>
        /// Restrict set of permissible operations
        /// </summary>
        KeyOps = 4,
        /// <summary>
        /// Base IV to be XORed with Partial IVs
        /// </summary>
        BaseIV = 5
    }
    /// <summary>
    /// COSE Key Type Parameters https://www.iana.org/assignments/cose/cose.xhtml#key-type-parameters
    /// </summary>
    public enum KeyTypeParameter
    {
        /// <summary>
        /// EC identifier
        /// </summary>
        Crv = -1,
        /// <summary>
        /// Public key bytes (AKP)
        /// </summary>
        Pub = -1,
        /// <summary>
        /// Private key bytes (AKP)
        /// </summary>
        Priv = -2,
        /// <summary>
        /// Key Value
        /// </summary>
        K = -1,
        /// <summary>
        /// x-coordinate
        /// </summary>
        X = -2,
        /// <summary>
        /// y-coordinate
        /// </summary>
        Y = -3,
        /// <summary>
        /// the RSA modulus n
        /// </summary>
        N = -1,
        /// <summary>
        /// the RSA public exponent e
        /// </summary>
        E = -2
    }
    /// <summary>
    /// COSE Key Types https://www.iana.org/assignments/cose/cose.xhtml#key-type
    /// </summary>
    public enum KeyType
    {
        /// <summary>
        /// This value is reserved
        /// </summary>
        Reserved = 0,
        /// <summary>
        /// Octet Key Pair
        /// </summary>
        OKP = 1,
        /// <summary>
        /// Elliptic Curve Keys w/ x- and y-coordinate pair
        /// </summary>
        EC2 = 2,
        /// <summary>
        /// RSA Key
        /// </summary>
        RSA = 3,
        /// <summary>
        /// Symmetric Keys
        /// </summary>
        Symmetric = 4,
        /// <summary>
        /// Algorithmic Key Pair (used by ML-DSA)
        /// </summary>
        AKP = 7
    }

    /// <summary>
    /// COSE Elliptic Curves https://www.iana.org/assignments/cose/cose.xhtml#elliptic-curves
    /// </summary>
    public enum EllipticCurve
    {
        /// <summary>
        /// This value is reserved
        /// </summary>
        Reserved = 0,
        /// <summary>
        /// NIST P-256 also known as secp256r1
        /// </summary>
        P256 = 1,
        /// <summary>
        /// NIST P-384 also known as secp384r1
        /// </summary>
        P384 = 2,
        /// <summary>
        /// NIST P-521 also known as secp521r1
        /// </summary>
        P521 = 3,
        /// <summary>
        /// X25519 for use w/ ECDH only
        /// </summary>
        X25519 = 4,
        /// <summary>
        /// X448 for use w/ ECDH only
        /// </summary>
        X448 = 5,
        /// <summary>
        /// Ed25519 for use w/ EdDSA only
        /// </summary>
        Ed25519 = 6,
        /// <summary>
        /// Ed448 for use w/ EdDSA only
        /// </summary>
        Ed448 = 7,
        /// <summary>
        /// secp256k1
        /// </summary>
        P256K = 8
    }

    public static int GetMLDsaPublicKeySize(Algorithm alg) => alg switch
    {
        Algorithm.ML_DSA_44 => 1312,
        Algorithm.ML_DSA_65 => 1952,
        Algorithm.ML_DSA_87 => 2592,
        _ => throw new ArgumentOutOfRangeException(nameof(alg))
    };

    public static int GetMLDsaSignatureSize(Algorithm alg) => alg switch
    {
        Algorithm.ML_DSA_44 => 2420,
        Algorithm.ML_DSA_65 => 3309,
        Algorithm.ML_DSA_87 => 4627,
        _ => throw new ArgumentOutOfRangeException(nameof(alg))
    };

    /// <summary>
    /// X.509 algorithm identifier for ML-DSA-44 (id-ml-dsa-44, FIPS 204 / RFC 9881).
    /// </summary>
    public const string OidMLDsa44 = "2.16.840.1.101.3.4.3.17";

    /// <summary>
    /// X.509 algorithm identifier for ML-DSA-65 (id-ml-dsa-65, FIPS 204 / RFC 9881).
    /// </summary>
    public const string OidMLDsa65 = "2.16.840.1.101.3.4.3.18";

    /// <summary>
    /// X.509 algorithm identifier for ML-DSA-87 (id-ml-dsa-87, FIPS 204 / RFC 9881).
    /// </summary>
    public const string OidMLDsa87 = "2.16.840.1.101.3.4.3.19";

    public static KeyType GetKeyTypeFromOid(string oid)
    {
        return oid switch
        {
            "1.2.840.10045.2.1" => KeyType.EC2, // ecPublicKey
            "1.2.840.113549.1.1.1" => KeyType.RSA,
            "1.3.101.112" => KeyType.OKP,
            OidMLDsa44 or OidMLDsa65 or OidMLDsa87 => KeyType.AKP,
            _ => throw new Fido2VerificationException(Fido2ErrorCode.InvalidCredentialPublicKey, $"Unknown public key algorithm OID {oid}")
        };
    }

    /// <summary>
    /// Maps an X.509 ML-DSA public key algorithm identifier to the corresponding COSE algorithm.
    /// </summary>
    /// <exception cref="ArgumentException">The OID is not an ML-DSA algorithm identifier.</exception>
    public static Algorithm GetMLDsaAlgorithmFromOid(string oid)
    {
        return oid switch
        {
            OidMLDsa44 => Algorithm.ML_DSA_44,
            OidMLDsa65 => Algorithm.ML_DSA_65,
            OidMLDsa87 => Algorithm.ML_DSA_87,
            _ => throw new ArgumentException($"Not an ML-DSA algorithm identifier. Was {oid}", nameof(oid))
        };
    }
}
