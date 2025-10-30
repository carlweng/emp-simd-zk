#pragma once

#include "seal/seal.h"
#include "seal/ciphertext.h"
#include "seal/randomgen.h"
#include "seal/randomtostd.h"
#include "seal/util/iterator.h"
#include "seal/util/clipnormal.h"
#include "seal/util/common.h"
#include "seal/util/globals.h"
#include "seal/util/ntt.h"
#include "seal/util/polyarithsmallmod.h"
#include "seal/util/polycore.h"
#include "seal/util/rlwe.h"
#include "seal/util/scalingvariant.h"

namespace seal {
namespace util {

// symmetric encryption with specific public seed and seed for noise
static void encrypt_zero_symmetric_seeding_all(
    const SecretKey &secret_key, const SEALContext &context, parms_id_type parms_id, bool is_ntt_form,
    const prng_seed_type &public_seed, const prng_seed_type &noise_seed, Ciphertext &destination)
{
    // save the public seed 
    bool save_seed = true;
#ifdef SEAL_DEBUG
    if (!is_valid_for(secret_key, context))
    {
        throw invalid_argument("secret key is not valid for the encryption parameters");
    }
#endif
    // We use a fresh memory pool with `clear_on_destruction' enabled.
    MemoryPoolHandle pool = MemoryManager::GetPool(mm_prof_opt::mm_force_new, true);

    auto &context_data = *context.get_context_data(parms_id);
    auto &parms = context_data.parms();
    auto &coeff_modulus = parms.coeff_modulus();
    auto &plain_modulus = parms.plain_modulus();
    size_t coeff_modulus_size = coeff_modulus.size();
    size_t coeff_count = parms.poly_modulus_degree();
    auto ntt_tables = context_data.small_ntt_tables();
    size_t encrypted_size = 2;
    scheme_type type = parms.scheme();

    // If a polynomial is too small to store UniformRandomGeneratorInfo,
    // it is best to just disable save_seed. Note that the size needed is
    // the size of UniformRandomGeneratorInfo plus one (uint64_t) because
    // of an indicator word that indicates a seeded ciphertext.
    size_t poly_uint64_count = mul_safe(coeff_count, coeff_modulus_size);
    size_t prng_info_byte_count =
        static_cast<size_t>(UniformRandomGeneratorInfo::SaveSize(compr_mode_type::none));
    size_t prng_info_uint64_count =
        divide_round_up(prng_info_byte_count, static_cast<size_t>(bytes_per_uint64));
    if (save_seed && poly_uint64_count < prng_info_uint64_count + 1)
    {
        save_seed = false;
    }

    destination.resize(context, parms_id, encrypted_size);
    destination.is_ntt_form() = is_ntt_form;
    destination.scale() = 1.0;
    destination.correction_factor() = 1;

    // Set up a new default PRNG for expanding u from the seed sampled above
    auto ciphertext_prng = UniformRandomGeneratorFactory::DefaultFactory()->create(public_seed);

    // Generate ciphertext: (c[0], c[1]) = ([-(as+ e)]_q, a) in BFV/CKKS
    // Generate ciphertext: (c[0], c[1]) = ([-(as+pe)]_q, a) in BGV
    uint64_t *c0 = destination.data();
    uint64_t *c1 = destination.data(1);

    // Sample a uniformly at random
    if (is_ntt_form || !save_seed)
    {
        // Sample the NTT form directly
        sample_poly_uniform(ciphertext_prng, parms, c1);
    }
    else if (save_seed)
    {
        // Sample non-NTT form and store the seed
        sample_poly_uniform(ciphertext_prng, parms, c1);
        for (size_t i = 0; i < coeff_modulus_size; i++)
        {
            // Transform the c1 into NTT representation
            ntt_negacyclic_harvey(c1 + i * coeff_count, ntt_tables[i]);
        }
    }

    // Set up a new default PRNG for expanding u from the seed sampled above
    auto noise_prng = UniformRandomGeneratorFactory::DefaultFactory()->create(noise_seed);

    // Sample e <-- chi
    auto noise(allocate_poly(coeff_count, coeff_modulus_size, pool));
    SEAL_NOISE_SAMPLER(noise_prng, parms, noise.get());

    // Calculate -(as+ e) (mod q) and store in c[0] in BFV/CKKS
    // Calculate -(as+pe) (mod q) and store in c[0] in BGV
    for (size_t i = 0; i < coeff_modulus_size; i++)
    {
        dyadic_product_coeffmod(
            secret_key.data().data() + i * coeff_count, c1 + i * coeff_count, coeff_count, coeff_modulus[i],
            c0 + i * coeff_count);
        if (is_ntt_form)
        {
            // Transform the noise e into NTT representation
            ntt_negacyclic_harvey(noise.get() + i * coeff_count, ntt_tables[i]);
        }
        else
        {
            inverse_ntt_negacyclic_harvey(c0 + i * coeff_count, ntt_tables[i]);
        }

        if (type == scheme_type::bgv)
        {
            // noise = pe instead of e in BGV
            multiply_poly_scalar_coeffmod(
                noise.get() + i * coeff_count, coeff_count, plain_modulus.value(), coeff_modulus[i],
                noise.get() + i * coeff_count);
        }

        // c0 = as + noise
        add_poly_coeffmod(
            noise.get() + i * coeff_count, c0 + i * coeff_count, coeff_count, coeff_modulus[i],
            c0 + i * coeff_count);
        // (as + noise, a) -> (-(as + noise), a),
        negate_poly_coeffmod(c0 + i * coeff_count, coeff_count, coeff_modulus[i], c0 + i * coeff_count);
    }

    if (!is_ntt_form && !save_seed)
    {
        for (size_t i = 0; i < coeff_modulus_size; i++)
        {
            // Transform the c1 into non-NTT representation
            inverse_ntt_negacyclic_harvey(c1 + i * coeff_count, ntt_tables[i]);
        }
    }

    if (save_seed)
    {
        UniformRandomGeneratorInfo prng_info = ciphertext_prng->info();

        // Write prng_info to destination.data(1) after an indicator word
        c1[0] = static_cast<uint64_t>(0xFFFFFFFFFFFFFFFFULL);
        prng_info.save(reinterpret_cast<seal_byte *>(c1 + 1), prng_info_byte_count, compr_mode_type::none);
    }
}

} // namespace util

class EncryptorExtended : public Encryptor
{
private:
    /* data */
public:
    EncryptorExtended(const SEALContext &context, const SecretKey &secret_key) :
        Encryptor(context, secret_key) {}
    
    void encrypt_zero_internal_seeding_all(
        const SEALContext &context_, const SecretKey &secret_key_,
        parms_id_type parms_id, bool is_asymmetric, const prng_seed_type &public_seed, 
        const prng_seed_type &noise_seed, Ciphertext &destination, MemoryPoolHandle pool) const {
            // Verify parameters.
            if (!pool)
            {
                throw std::invalid_argument("pool is uninitialized");
            }

            auto context_data_ptr = context_.get_context_data(parms_id);
            if (!context_data_ptr)
            {
                throw std::invalid_argument("parms_id is not valid for encryption parameters");
            }

            auto &context_data = *context_.get_context_data(parms_id);
            auto &parms = context_data.parms();
            size_t coeff_modulus_size = parms.coeff_modulus().size();
            size_t coeff_count = parms.poly_modulus_degree();
            bool is_ntt_form = false;

            if (parms.scheme() == scheme_type::ckks)
            {
                is_ntt_form = true;
            }
            else if (parms.scheme() != scheme_type::bfv && parms.scheme() != scheme_type::bgv)
            {
                throw std::invalid_argument("unsupported scheme");
            }

            // Resize destination and save results
            destination.resize(context_, parms_id, 2);

            // If asymmetric key encryption
            if (is_asymmetric)
            {
                // TODO: we just don't need asymmetric key encryption currently
            }
            else
            {
                // Does not require modulus switching
                util::encrypt_zero_symmetric_seeding_all(
                    secret_key_, context_, parms_id, is_ntt_form, public_seed, noise_seed, destination);
            }
    }

    void encrypt_internal_seeding_all(
        const SEALContext &context_, const SecretKey &secret_key_,
        const Plaintext &plain, bool is_asymmetric, const prng_seed_type &public_seed, 
        const prng_seed_type &noise_seed, Ciphertext &destination, MemoryPoolHandle pool) const {
            // Minimal verification that the keys are set
            if (is_asymmetric)
            {
                // TODO: we just don't need the asymmetric case currently
            }
            else
            {
                if (!is_metadata_valid_for(secret_key_, context_))
                {
                    throw std::logic_error("secret key is not set");
                }
            }

            // Verify that plain is valid
            if (!is_valid_for(plain, context_))
            {
                throw std::invalid_argument("plain is not valid for encryption parameters");
            }

            auto scheme = context_.key_context_data()->parms().scheme();
            if (scheme == scheme_type::bfv)
            {
                // TODO: we just don't work on bfv currently
            }
            else if (scheme == scheme_type::ckks)
            {
                // TODO: we just don't work on ckks currently
            }
            else if (scheme == scheme_type::bgv)
            {
                if (plain.is_ntt_form())
                {
                    throw std::invalid_argument("plain cannot be in NTT form");
                }
                encrypt_zero_internal_seeding_all(context_, secret_key_, 
                    context_.first_parms_id(), is_asymmetric, public_seed, noise_seed, destination, pool);
                auto context_data_ptr = context_.first_context_data();
                auto &parms = context_data_ptr->parms();
                size_t coeff_count = parms.poly_modulus_degree();
                // c_{0} = pk_{0}*u + p*e_{0} + M
                util::add_plain_without_scaling_variant(
                    plain, *context_data_ptr, util::RNSIter(destination.data(0), coeff_count));
            }
            else
            {
                throw std::invalid_argument("unsupported scheme");
            }
    }

    inline void encrypt_symmetric(
        const SEALContext &context_, const SecretKey &secret_key_,
        const Plaintext &plain, const prng_seed_type &public_seed, const prng_seed_type &noise_seed,
        Ciphertext &destination, MemoryPoolHandle pool = MemoryManager::GetPool()) const
    {
        encrypt_internal_seeding_all(
            context_, secret_key_, plain, false, public_seed, noise_seed, destination, pool);
    }
};

} // namespace seal