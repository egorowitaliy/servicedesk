/* Build-only regression: actual MIT GSS initiation/acceptance in ephemeral realm.
 * Never installed in runtime; PAC policy remains active in production helper. */
#define main sd_runtime_main
#include "gss-check.c"
#undef main
#define CHECK(v) do { if(!(v)){fprintf(stderr,"CBT test assertion at %d\n",__LINE__);return 1;} } while(0)
static int exchange(gss_name_t target,gss_cred_id_t cred,gss_OID mech,
                    gss_channel_bindings_t client_cb,gss_channel_bindings_t server_cb,int want){
    OM_uint32 maj,min,x,flags=0;
    gss_ctx_id_t client=GSS_C_NO_CONTEXT,server=GSS_C_NO_CONTEXT;
    gss_buffer_desc in=GSS_C_EMPTY_BUFFER,reply=GSS_C_EMPTY_BUFFER,last=GSS_C_EMPTY_BUFFER;
    int success=0;
    maj=initiate(target,mech,&client,GSS_C_NO_BUFFER,&in,&flags,client_cb);
    if(maj!=GSS_S_CONTINUE_NEEDED||!in.length)goto end;
    maj=gss_accept_sec_context(&min,&server,cred,&in,server_cb,NULL,NULL,&reply,&flags,NULL,NULL);
    if(want){
        if(maj!=GSS_S_COMPLETE||!bound(flags)||!(flags&GSS_C_MUTUAL_FLAG)||!reply.length)goto end;
        maj=initiate(target,mech,&client,&reply,&last,&flags,client_cb);
        success=maj==GSS_S_COMPLETE&&(flags&GSS_C_MUTUAL_FLAG)&&last.length==0;
    }else{
        /* Only a true binding mismatch or a completed unbound context is evidence. */
        success=GSS_ROUTINE_ERROR(maj)==GSS_S_BAD_BINDINGS||(maj==GSS_S_COMPLETE&&!bound(flags));
    }
end:
    if(client)gss_delete_sec_context(&x,&client,GSS_C_NO_BUFFER);
    if(server)gss_delete_sec_context(&x,&server,GSS_C_NO_BUFFER);
    gss_release_buffer(&x,&in);gss_release_buffer(&x,&reply);gss_release_buffer(&x,&last);
    return success;
}
int main(int argc,char **argv){
    CHECK(argc==3);
    struct gss_channel_bindings_struct a,b;
    unsigned char aa[85],bb[85];
    char good[129],bad[129];memset(good,'a',64);good[64]=0;memset(bad,'b',64);bad[64]=0;
    CHECK(make_binding(good,&a,aa)&&make_binding(bad,&b,bb));
    CHECK(a.initiator_addrtype==0&&a.acceptor_addrtype==0&&a.application_data.length==53);
    CHECK(!memcmp(aa,"tls-server-end-point:",21)&&aa[21]==0xaa&&aa[52]==0xaa);
    CHECK(!make_binding("bad",&b,bb));CHECK(make_binding(bad,&b,bb));
    gss_name_t target=GSS_C_NO_NAME;gss_cred_id_t cred=GSS_C_NO_CREDENTIAL;OM_uint32 x;
    CHECK(import(argv[1],&target)&&acquire(target,argv[2],&cred));
    gss_OID mechs[]={gss_mech_krb5,&spnego};
    for(size_t i=0;i<2;i++){
        CHECK(exchange(target,cred,mechs[i],&a,&a,1));puts("PASS: matching CBT and mutual AP-REP");
        CHECK(exchange(target,cred,mechs[i],&b,&a,0));puts("PASS: mismatched CBT rejected by strict policy");
        CHECK(exchange(target,cred,mechs[i],GSS_C_NO_CHANNEL_BINDINGS,&a,0));puts("PASS: omitted CBT rejected by strict policy");
    }
    gss_release_cred(&x,&cred);gss_release_name(&x,&target);return 0;
}
