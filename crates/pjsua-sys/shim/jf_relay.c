/*
 * What rustone-relay needs from the SIP stack and pjsua doesn't offer:
 * a registrar for one phone, a gate in front of new calls, and offers
 * limited to one side's codecs.
 */
#include <pjsua-lib/pjsua.h>

#define REALM "rustone-relay"
#define PHONE_USER "phone"

/* The phone registered (expires > 0) or left (0); `addr:port` is where its
 * request came from. */
typedef void (*jf_phone_cb)(const char *addr, int port, int is_tcp, unsigned expires);

static struct {
    pj_bool_t installed;
    int phone_port;
    char line_addr[PJ_INET6_ADDRSTRLEN];
    char phone_addr[PJ_INET6_ADDRSTRLEN];
    char password[64];
    char nonce[33];
    pjsip_auth_srv auth;
    jf_phone_cb cb;
    pj_pool_t *pool;
} relay;

static pj_bool_t relay_on_rx_request(pjsip_rx_data *rdata);

static pjsip_module relay_module = {
    NULL, NULL,
    { "mod-jf-relay", 12 },
    -1,
    /* Before the dialogs and pjsua see a request. */
    PJSIP_MOD_PRIORITY_UA_PROXY_LAYER - 1,
    NULL, NULL, NULL, NULL,
    &relay_on_rx_request,
    NULL, NULL, NULL, NULL
};

static pj_status_t lookup_password(pj_pool_t *pool, const pj_str_t *realm,
                                   const pj_str_t *user, pjsip_cred_info *cred)
{
    PJ_UNUSED_ARG(pool);
    if (pj_strcmp2(user, PHONE_USER) != 0)
        return PJSIP_EAUTHACCNOTFOUND;
    pj_bzero(cred, sizeof(*cred));
    cred->realm = *realm;
    cred->scheme = pj_str("digest");
    cred->username = *user;
    cred->data_type = PJSIP_CRED_DATA_PLAIN_PASSWD;
    cred->data = pj_str(relay.password);
    return PJ_SUCCESS;
}

/* Whether a request arrived on the phone's port. */
int jf_relay_from_phone_side(const pjsip_rx_data *rdata)
{
    return pj_sockaddr_get_port(&rdata->tp_info.transport->local_addr) == relay.phone_port;
}

static void respond(pjsip_rx_data *rdata, int code)
{
    pjsip_endpt_respond_stateless(pjsua_get_pjsip_endpt(), rdata, code, NULL, NULL, NULL);
}

static void challenge(pjsip_rx_data *rdata, pj_bool_t stale)
{
    pjsip_endpoint *endpt = pjsua_get_pjsip_endpt();
    pjsip_tx_data *tdata;
    pj_str_t qop = pj_str("auth"), nonce = pj_str(relay.nonce);

    if (pjsip_endpt_create_response(endpt, rdata, 401, NULL, &tdata) != PJ_SUCCESS)
        return;
    pjsip_auth_srv_challenge(&relay.auth, &qop, &nonce, NULL, stale, tdata);
    pjsip_endpt_send_response2(endpt, rdata, tdata, NULL, NULL);
}

static void handle_register(pjsip_rx_data *rdata)
{
    pjsip_endpoint *endpt = pjsua_get_pjsip_endpt();
    pjsip_msg *msg = rdata->msg_info.msg;
    pjsip_authorization_hdr *auth;
    pjsip_contact_hdr *contact, *copy;
    pjsip_expires_hdr *expires_hdr;
    pjsip_tx_data *tdata;
    unsigned expires = 3600;
    int code = 0;

    auth = (pjsip_authorization_hdr *)pjsip_msg_find_hdr(msg, PJSIP_H_AUTHORIZATION, NULL);
    if (!auth) {
        challenge(rdata, PJ_FALSE);
        return;
    }
    /* A nonce from an earlier run: ask again rather than accept a replay. */
    if (pj_strcmp2(&auth->credential.digest.nonce, relay.nonce) != 0) {
        challenge(rdata, PJ_TRUE);
        return;
    }
    if (pjsip_auth_srv_verify(&relay.auth, rdata, &code) != PJ_SUCCESS) {
        PJ_LOG(2, ("jf_relay", "phone sign-in refused from %s", rdata->pkt_info.src_name));
        respond(rdata, 403);
        return;
    }

    expires_hdr = (pjsip_expires_hdr *)pjsip_msg_find_hdr(msg, PJSIP_H_EXPIRES, NULL);
    if (expires_hdr)
        expires = expires_hdr->ivalue;
    contact = (pjsip_contact_hdr *)pjsip_msg_find_hdr(msg, PJSIP_H_CONTACT, NULL);
    if (contact && contact->expires != PJSIP_EXPIRES_NOT_SPECIFIED)
        expires = contact->expires;
    if (expires > 3600)
        expires = 3600;

    if (pjsip_endpt_create_response(endpt, rdata, 200, NULL, &tdata) != PJ_SUCCESS)
        return;
    if (contact && !contact->star && expires > 0) {
        copy = (pjsip_contact_hdr *)pjsip_hdr_clone(tdata->pool, contact);
        copy->expires = expires;
        pjsip_msg_add_hdr(tdata->msg, (pjsip_hdr *)copy);
    }
    pjsip_endpt_send_response2(endpt, rdata, tdata, NULL, NULL);

    if (contact) {
        const char *addr = expires ? rdata->pkt_info.src_name : "";
        pj_ansi_strxcpy(relay.phone_addr, addr, sizeof(relay.phone_addr));
        relay.cb(rdata->pkt_info.src_name, rdata->pkt_info.src_port,
                 (rdata->tp_info.transport->flag & PJSIP_TRANSPORT_RELIABLE) != 0, expires);
    }
}

static pj_bool_t relay_on_rx_request(pjsip_rx_data *rdata)
{
    const pjsip_method *method = &rdata->msg_info.msg->line.req.method;
    const char *allowed;

    if (jf_relay_from_phone_side(rdata)) {
        if (method->id == PJSIP_REGISTER_METHOD) {
            handle_register(rdata);
            return PJ_TRUE;
        }
        allowed = relay.phone_addr;
    } else {
        allowed = relay.line_addr;
    }
    /* Everything else only from the signed-in phone or the router. */
    if (*allowed && pj_ansi_strcmp(rdata->pkt_info.src_name, allowed) == 0)
        return PJ_FALSE;
    if (method->id != PJSIP_ACK_METHOD)
        respond(rdata, 403);
    return PJ_TRUE;
}

/* After pjsua_init. `line_addr` is the router's IP address. */
pj_status_t jf_relay_install(int phone_port, const char *line_addr,
                             const char *password, jf_phone_cb cb)
{
    pj_str_t realm = pj_str(REALM);
    pj_status_t status;

    pj_bzero(&relay, sizeof(relay));
    relay.phone_port = phone_port;
    relay.cb = cb;
    pj_ansi_strxcpy(relay.line_addr, line_addr, sizeof(relay.line_addr));
    pj_ansi_strxcpy(relay.password, password, sizeof(relay.password));
    pj_create_random_string(relay.nonce, sizeof(relay.nonce) - 1);
    relay.pool = pjsua_pool_create("jf_relay", 1000, 1000);
    if (!relay.pool)
        return PJ_ENOMEM;
    status = pjsip_auth_srv_init(relay.pool, &relay.auth, &realm, &lookup_password, 0);
    if (status == PJ_SUCCESS)
        status = pjsip_endpt_register_module(pjsua_get_pjsip_endpt(), &relay_module);
    relay.installed = status == PJ_SUCCESS;
    return status;
}

/* Before pjsua_destroy. */
void jf_relay_remove(void)
{
    if (relay.installed)
        pjsip_endpt_unregister_module(pjsua_get_pjsip_endpt(), &relay_module);
    relay.installed = PJ_FALSE;
    if (relay.pool)
        pj_pool_release(relay.pool);
    relay.pool = NULL;
}

/*
 * Leaves only AMR (`amr`) or only non-AMR codecs in an offer's audio, plus
 * telephone-event: the router's line speaks AMR, and phone apps don't.
 * An offer that would end up without a codec stays as it is.
 */
void jf_sdp_limit_codecs(pjmedia_sdp_session *sdp, int amr)
{
    unsigned m, i, kept, voice;

    for (m = 0; m < sdp->media_count; ++m) {
        pjmedia_sdp_media *media = sdp->media[m];
        pj_bool_t keep[PJMEDIA_MAX_SDP_FMT];

        if (pj_stricmp2(&media->desc.media, "audio") != 0)
            continue;
        voice = 0;
        for (i = 0; i < media->desc.fmt_count; ++i) {
            const pjmedia_sdp_attr *attr = pjmedia_sdp_media_find_attr2(media, "rtpmap", &media->desc.fmt[i]);
            pjmedia_sdp_rtpmap map;
            pj_bool_t is_amr = PJ_FALSE, is_event = PJ_FALSE;

            /* Without an rtpmap it's one of the static types (G.711). */
            if (attr && pjmedia_sdp_attr_get_rtpmap(attr, &map) == PJ_SUCCESS) {
                is_amr = pj_stricmp2(&map.enc_name, "AMR") == 0 || pj_stricmp2(&map.enc_name, "AMR-WB") == 0;
                is_event = pj_stricmp2(&map.enc_name, "telephone-event") == 0;
            }
            keep[i] = is_event || is_amr == (amr != 0);
            if (keep[i] && !is_event)
                ++voice;
        }
        if (!voice)
            continue;
        for (i = 0, kept = 0; i < media->desc.fmt_count; ++i) {
            if (keep[i]) {
                media->desc.fmt[kept++] = media->desc.fmt[i];
            } else {
                pjmedia_sdp_attr *attr = pjmedia_sdp_media_find_attr2(media, "rtpmap", &media->desc.fmt[i]);
                if (attr)
                    pjmedia_sdp_media_remove_attr(media, attr);
                attr = pjmedia_sdp_media_find_attr2(media, "fmtp", &media->desc.fmt[i]);
                if (attr)
                    pjmedia_sdp_media_remove_attr(media, attr);
            }
        }
        media->desc.fmt_count = kept;
    }
}
