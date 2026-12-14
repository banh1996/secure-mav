#pragma once
// Host-only substitute for the ESP32 mbedTLS peripheral API. Uses the independent
// rweather GCM implementation; this does NOT emulate peripheral timing or memory.
#include <AES.h>
#include <GCM.h>
#include "platform_util.h"
#define MBEDTLS_CIPHER_ID_AES 1
#define MBEDTLS_GCM_ENCRYPT 1
struct mbedtls_gcm_context { uint8_t key[16]; };
inline void mbedtls_gcm_init(mbedtls_gcm_context* c) { memset(c,0,sizeof(*c)); }
inline void mbedtls_gcm_free(mbedtls_gcm_context* c) { mbedtls_platform_zeroize(c,sizeof(*c)); }
inline int mbedtls_gcm_setkey(mbedtls_gcm_context* c,int,const uint8_t* key,unsigned bits) {
    if(bits!=128) return -1; memcpy(c->key,key,16); return 0;
}
inline int mbedtls_gcm_crypt_and_tag(mbedtls_gcm_context* c,int,size_t len,const uint8_t* iv,size_t ivlen,
    const uint8_t* aad,size_t alen,const uint8_t* in,uint8_t* out,size_t tlen,uint8_t* tag) {
    GCM<AES128> g; g.setKey(c->key,16); g.setIV(iv,ivlen); g.addAuthData(aad,alen);
    g.encrypt(out,in,len); g.computeTag(tag,tlen); return 0;
}
inline int mbedtls_gcm_auth_decrypt(mbedtls_gcm_context* c,size_t len,const uint8_t* iv,size_t ivlen,
    const uint8_t* aad,size_t alen,const uint8_t* tag,size_t tlen,const uint8_t* in,uint8_t* out) {
    GCM<AES128> g; g.setKey(c->key,16); g.setIV(iv,ivlen); g.addAuthData(aad,alen);
    g.decrypt(out,in,len); return g.checkTag(tag,tlen)?0:-1;
}
