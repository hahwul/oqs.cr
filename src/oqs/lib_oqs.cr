module Oqs
  @[Link("oqs", pkg_config: "liboqs")]
  private lib LibOQS
    # These declarations mirror the metadata at the start of the 0.16.x
    # structs. liboqs owns their allocation and dispatches the function pointers.
    struct KEM
      method_name : UInt8*
      alg_version : UInt8*
      claimed_nist_level : UInt8
      ind_cca : Bool
      length_public_key : LibC::SizeT
      length_secret_key : LibC::SizeT
      length_ciphertext : LibC::SizeT
      length_shared_secret : LibC::SizeT
      length_keypair_seed : LibC::SizeT
      length_encaps_seed : LibC::SizeT
    end

    struct SIG
      method_name : UInt8*
      alg_version : UInt8*
      claimed_nist_level : UInt8
      euf_cma : Bool
      suf_cma : Bool
      sig_with_ctx_support : Bool
      length_public_key : LibC::SizeT
      length_secret_key : LibC::SizeT
      length_signature : LibC::SizeT
    end

    fun init = OQS_init : Void
    fun thread_stop = OQS_thread_stop : Void
    fun version = OQS_version : UInt8*
    fun randombytes = OQS_randombytes(buffer : UInt8*, size : LibC::SizeT) : Void
    fun mem_cleanse = OQS_MEM_cleanse(buffer : Void*, size : LibC::SizeT) : Void
    fun mem_secure_bcmp = OQS_MEM_secure_bcmp(a : Void*, b : Void*, size : LibC::SizeT) : LibC::Int

    fun kem_alg_count = OQS_KEM_alg_count : LibC::Int
    fun kem_alg_identifier = OQS_KEM_alg_identifier(index : LibC::SizeT) : UInt8*
    fun kem_alg_is_enabled = OQS_KEM_alg_is_enabled(name : UInt8*) : LibC::Int
    fun kem_new = OQS_KEM_new(name : UInt8*) : KEM*
    fun kem_free = OQS_KEM_free(kem : KEM*) : Void
    fun kem_keypair = OQS_KEM_keypair(kem : KEM*, public_key : UInt8*, secret_key : UInt8*) : LibC::Int
    fun kem_keypair_derand = OQS_KEM_keypair_derand(kem : KEM*, public_key : UInt8*, secret_key : UInt8*, seed : UInt8*) : LibC::Int
    fun kem_encaps = OQS_KEM_encaps(kem : KEM*, ciphertext : UInt8*, shared_secret : UInt8*, public_key : UInt8*) : LibC::Int
    fun kem_encaps_derand = OQS_KEM_encaps_derand(kem : KEM*, ciphertext : UInt8*, shared_secret : UInt8*, public_key : UInt8*, seed : UInt8*) : LibC::Int
    fun kem_decaps = OQS_KEM_decaps(kem : KEM*, shared_secret : UInt8*, ciphertext : UInt8*, secret_key : UInt8*) : LibC::Int

    fun sig_alg_count = OQS_SIG_alg_count : LibC::Int
    fun sig_alg_identifier = OQS_SIG_alg_identifier(index : LibC::SizeT) : UInt8*
    fun sig_alg_is_enabled = OQS_SIG_alg_is_enabled(name : UInt8*) : LibC::Int
    fun sig_new = OQS_SIG_new(name : UInt8*) : SIG*
    fun sig_free = OQS_SIG_free(sig : SIG*) : Void
    fun sig_keypair = OQS_SIG_keypair(sig : SIG*, public_key : UInt8*, secret_key : UInt8*) : LibC::Int
    fun sig_sign = OQS_SIG_sign(sig : SIG*, signature : UInt8*, signature_size : LibC::SizeT*, message : UInt8*, message_size : LibC::SizeT, secret_key : UInt8*) : LibC::Int
    fun sig_sign_with_ctx_str = OQS_SIG_sign_with_ctx_str(sig : SIG*, signature : UInt8*, signature_size : LibC::SizeT*, message : UInt8*, message_size : LibC::SizeT, context : UInt8*, context_size : LibC::SizeT, secret_key : UInt8*) : LibC::Int
    fun sig_verify = OQS_SIG_verify(sig : SIG*, message : UInt8*, message_size : LibC::SizeT, signature : UInt8*, signature_size : LibC::SizeT, public_key : UInt8*) : LibC::Int
    fun sig_verify_with_ctx_str = OQS_SIG_verify_with_ctx_str(sig : SIG*, message : UInt8*, message_size : LibC::SizeT, signature : UInt8*, signature_size : LibC::SizeT, context : UInt8*, context_size : LibC::SizeT, public_key : UInt8*) : LibC::Int
  end
end
