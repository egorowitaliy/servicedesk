#define _POSIX_C_SOURCE 200809L
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_ext.h>
#include <gssapi/gssapi_krb5.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>
#include <unistd.h>

#define LIMIT (128u * 1024u)
static unsigned char spnego_bytes[] = {0x2b,0x06,0x01,0x05,0x05,0x02};
static gss_OID_desc spnego = {sizeof spnego_bytes, spnego_bytes};
static int oid_eq(gss_OID a, gss_OID b) {
    return a && b && a->length == b->length && !memcmp(a->elements,b->elements,a->length);
}
static void status(const char *where, OM_uint32 major, OM_uint32 minor) {
    fprintf(stderr,"%s: GSS major=%u minor=%u\n",where,(unsigned)major,(unsigned)minor);
}
static int import(const char *text, gss_name_t *name) {
    OM_uint32 maj,min; gss_buffer_desc b={strlen(text),(void *)text};
    maj=gss_import_name(&min,&b,GSS_KRB5_NT_PRINCIPAL_NAME,name);
    if(maj!=GSS_S_COMPLETE){status("import name",maj,min);return 0;} return 1;
}
static int acquire(gss_name_t target,const char *kt,gss_cred_id_t *cred) {
    OM_uint32 maj,min,x;
    gss_OID_set all=GSS_C_NO_OID_SET, krb=GSS_C_NO_OID_SET;
    gss_key_value_element_desc kv={"keytab",kt};
    gss_key_value_set_desc store={1,&kv};
    int ok=0;
    if((maj=gss_create_empty_oid_set(&min,&all))!=GSS_S_COMPLETE)goto done;
    if((maj=gss_add_oid_set_member(&min,gss_mech_krb5,&all))!=GSS_S_COMPLETE)goto done;
    if((maj=gss_add_oid_set_member(&min,&spnego,&all))!=GSS_S_COMPLETE)goto done;
    if((maj=gss_acquire_cred_from(&min,target,GSS_C_INDEFINITE,all,GSS_C_ACCEPT,&store,cred,NULL,NULL))!=GSS_S_COMPLETE)goto done;
    if((maj=gss_create_empty_oid_set(&min,&krb))!=GSS_S_COMPLETE)goto done;
    if((maj=gss_add_oid_set_member(&min,gss_mech_krb5,&krb))!=GSS_S_COMPLETE)goto done;
    if((maj=gss_set_neg_mechs(&min,*cred,krb))!=GSS_S_COMPLETE)goto done;
    ok=1;
done:
    if(!ok)status("acceptor credential setup",maj,min);
    if(all)gss_release_oid_set(&x,&all);
    if(krb)gss_release_oid_set(&x,&krb);
    return ok;
}
static void hex(const void *p,size_t n) {
    const unsigned char *b=p;
    for(size_t i=0;i<n;i++) printf("%02x",(unsigned)b[i]);
    putchar('\n');
}
/* MS-PAC UPN_DNS_INFO extension: authenticated binary SID, not a username lookup. */
static uint16_t le16(const unsigned char *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1]<<8));
}
static uint32_t le32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}
static uint64_t le64(const unsigned char *p) {
    return (uint64_t)le32(p) | ((uint64_t)le32(p+4)<<32);
}
static int parse_sid(const unsigned char *p,size_t n,unsigned char sid[28]) {
    if(n<20 || !(le32(p+8)&2u))return 0;
    size_t off[4],len[4];
    const size_t field[4]={0,4,12,16};
    for(size_t i=0;i<4;i++){
        len[i]=le16(p+field[i]);off[i]=le16(p+field[i]+2);
        if(!len[i]||off[i]<20||off[i]>n||len[i]>n-off[i])return 0;
        if(i<3&&(len[i]%2||off[i]%2))return 0;
        for(size_t j=0;j<i;j++)if(off[i]<off[j]+len[j]&&off[j]<off[i]+len[i])return 0;
    }
    if(len[3]!=28)return 0;
    const unsigned char *q=p+off[3];
    static const unsigned char prefix[]={1,5,0,0,0,0,0,5,21,0,0,0};
    if(memcmp(q,prefix,sizeof prefix)||!le32(q+24))return 0;
    memcpy(sid,q,28);return 1;
}
static int parse_authtime(const unsigned char *p,size_t n,uint64_t *ft) {
    if(n<10)return 0;
    size_t namesize=le16(p+8);
    if(!namesize||namesize%2||namesize>n-10)return 0;
    *ft=le64(p);
    /* FILETIME, reject pre-Unix values and out-of-range future timestamps. */
    const uint64_t epoch=UINT64_C(116444736000000000);
    time_t now=time(NULL);
    if(now<0 || *ft<epoch || (*ft-epoch)/UINT64_C(10000000)>(uint64_t)now+300)return 0;
    return 1;
}
static int authenticated_attr(gss_name_t src,const char *label,gss_buffer_t value) {
    OM_uint32 maj,min,x;
    int authenticated=0,complete=0,more=-1;
    gss_buffer_desc attr={strlen(label),(void *)label},shown=GSS_C_EMPTY_BUFFER;
    maj=gss_get_name_attribute(&min,src,&attr,&authenticated,&complete,value,&shown,&more);
    gss_release_buffer(&x,&shown);
    return maj==GSS_S_COMPLETE&&authenticated&&complete&&more==0&&value->length>0&&value->length<=LIMIT;
}
static int verified_pac(gss_name_t src,unsigned char sid[28],uint64_t *ft) {
    OM_uint32 x;
    gss_buffer_desc upn=GSS_C_EMPTY_BUFFER,client=GSS_C_EMPTY_BUFFER;
    int ok=authenticated_attr(src,"urn:mspac:upn-dns-info",&upn)&&
        parse_sid(upn.value,upn.length,sid)&&
        authenticated_attr(src,"urn:mspac:client-info",&client)&&
        parse_authtime(client.value,client.length,ft);
    gss_release_buffer(&x,&upn);gss_release_buffer(&x,&client);
    return ok;
}
/* RFC 5929 tls-server-end-point, SSPI empty address fields (zero). */
static int make_binding(const char *digest,struct gss_channel_bindings_struct *cb,unsigned char app[85]) {
    const char prefix[]="tls-server-end-point:";
    size_t n=strlen(digest);
    if(n!=64&&n!=96&&n!=128)return 0;
    memset(cb,0,sizeof *cb);
    memcpy(app,prefix,sizeof prefix-1);
    for(size_t i=0;i<n;i+=2){
        unsigned int v=0;
        for(size_t j=0;j<2;j++){
            unsigned char c=(unsigned char)digest[i+j];
            if(c>='0'&&c<='9')v=v*16+c-'0';
            else if(c>='a'&&c<='f')v=v*16+c-'a'+10;
            else return 0;
        }
        app[sizeof prefix-1+i/2]=(unsigned char)v;
    }
    cb->application_data.value=app;cb->application_data.length=sizeof prefix-1+n/2;
    return 1;
}
static int bound(OM_uint32 flags) {return (flags&GSS_C_CHANNEL_BOUND_FLAG)!=0;}
static int accept_token(gss_name_t target,gss_cred_id_t cred,gss_buffer_t input,gss_buffer_t reply,gss_ctx_id_t *context,int report,gss_channel_bindings_t binding) {
    OM_uint32 maj,min,x,flags=0,life=0;
    gss_name_t src=GSS_C_NO_NAME, dst=GSS_C_NO_NAME;
    gss_cred_id_t delegated=GSS_C_NO_CREDENTIAL;
    gss_OID actual=GSS_C_NO_OID;
    gss_buffer_desc display=GSS_C_EMPTY_BUFFER;
    int ok=0, equal=0, local=0, open=0;
    unsigned char sid[28]; uint64_t authft=0;
    maj=gss_accept_sec_context(&min,context,cred,input,binding,&src,&actual,reply,&flags,&life,&delegated);
    if(maj!=GSS_S_COMPLETE){status("accept",maj,min);goto done;}
    if(!bound(flags)){fprintf(stderr,"accept: channel binding required\n");goto done;}
    if(!oid_eq(actual,gss_mech_krb5)||delegated!=GSS_C_NO_CREDENTIAL||
       (flags&(GSS_C_DELEG_FLAG|GSS_C_ANON_FLAG))||!(flags&GSS_C_INTEG_FLAG)||life==0){fprintf(stderr,"accept: policy rejected\n");goto done;}
    maj=gss_inquire_context(&min,*context,NULL,&dst,&life,NULL,NULL,&local,&open);
    if(maj!=GSS_S_COMPLETE||local||!open||life==0){status("context",maj,min);goto done;}
    maj=gss_compare_name(&min,dst,target,&equal);
    if(maj!=GSS_S_COMPLETE||!equal){fprintf(stderr,"accept: wrong target\n");goto done;}
    maj=gss_display_name(&min,src,&display,NULL);
    if(maj!=GSS_S_COMPLETE||display.length==0||display.length>1024||reply->length>LIMIT){status("display name",maj,min);goto done;}
    if(!verified_pac(src,sid,&authft)){fprintf(stderr,"accept: authenticated PAC SID/time unavailable\n");goto done;}
    if(report){
        int authenticated=0, complete=0, more=-1;
        char attr_text[]="urn:mspac:logon-info";
        gss_buffer_desc attr={sizeof attr_text-1,attr_text}, val=GSS_C_EMPTY_BUFFER,shown=GSS_C_EMPTY_BUFFER;
        OM_uint32 a=gss_get_name_attribute(&min,src,&attr,&authenticated,&complete,&val,&shown,&more);
        printf("OK\nprincipal_hex=");hex(display.value,display.length);
        printf("reply_hex=");hex(reply->value,reply->length);
        printf("sid_hex=");hex(sid,sizeof sid);
        printf("auth_filetime=%" PRIu64 "\n",authft);
        printf("mutual=%d\npac_logon_info_authenticated=%d\nchannel_bound=1\n",!!(flags&GSS_C_MUTUAL_FLAG),a==GSS_S_COMPLETE&&authenticated&&complete&&val.length>0);
        gss_release_buffer(&x,&val);gss_release_buffer(&x,&shown);
    }
    ok=1;
done:
    if(src)gss_release_name(&x,&src);
    if(dst)gss_release_name(&x,&dst);
    if(delegated)gss_release_cred(&x,&delegated);
    gss_release_buffer(&x,&display);
    return ok;
}
static OM_uint32 initiate(gss_name_t target,gss_OID mech,gss_ctx_id_t *ctx,gss_buffer_t input,gss_buffer_t output,OM_uint32 *flags,gss_channel_bindings_t binding) {
    OM_uint32 maj,min;
    maj=gss_init_sec_context(&min,GSS_C_NO_CREDENTIAL,ctx,target,mech,
        GSS_C_MUTUAL_FLAG|GSS_C_REPLAY_FLAG|GSS_C_SEQUENCE_FLAG|GSS_C_INTEG_FLAG,
        0,binding,input,NULL,output,flags,NULL);
    if(maj!=GSS_S_COMPLETE&&maj!=GSS_S_CONTINUE_NEEDED)status("initiate",maj,min);
    return maj;
}
int main(int argc,char **argv) {
    int rc=2;
    OM_uint32 x,flags=0,maj;
    gss_name_t target=GSS_C_NO_NAME;
    gss_cred_id_t cred=GSS_C_NO_CREDENTIAL;
    gss_ctx_id_t server=GSS_C_NO_CONTEXT,client=GSS_C_NO_CONTEXT;
    gss_buffer_desc input=GSS_C_EMPTY_BUFFER,reply=GSS_C_EMPTY_BUFFER,final=GSS_C_EMPTY_BUFFER;
    unsigned char *bytes=NULL;
    int issue=0,mutual=0;
    struct gss_channel_bindings_struct cb; unsigned char app[85];
    gss_channel_bindings_t binding=GSS_C_NO_CHANNEL_BINDINGS;
    if(argc!=4&&argc!=5){fprintf(stderr,"usage: gss-check accept|issue-spnego|issue-krb5|mutual-spnego|mutual-krb5 principal FILE:keytab [tls-leaf-digest-hex]\n");return 2;}
    if(!strcmp(argv[1],"issue-spnego")||!strcmp(argv[1],"issue-krb5"))issue=1;
    else if(!strcmp(argv[1],"mutual-spnego")||!strcmp(argv[1],"mutual-krb5"))mutual=1;
    else if(strcmp(argv[1],"accept"))return 2;
    if(argc==5){if(!make_binding(argv[4],&cb,app))return 2;binding=&cb;}
    if(!issue&&!binding){fprintf(stderr,"accept: channel binding configuration required\n");return 2;}
    if(!import(argv[2],&target))goto done;
    if(!issue&&!acquire(target,argv[3],&cred))goto done;
    if(issue||mutual){
        gss_OID mech=strstr(argv[1],"spnego")?&spnego:gss_mech_krb5;
        maj=initiate(target,mech,&client,GSS_C_NO_BUFFER,&input,&flags,binding);
        if(maj!=GSS_S_CONTINUE_NEEDED||input.length==0||input.length>LIMIT)goto done;
        if(issue){if(fwrite(input.value,1,input.length,stdout)==input.length&&fflush(stdout)==0)rc=0;goto done;}
        if(!accept_token(target,cred,&input,&reply,&server,0,binding)||reply.length==0)goto done;
        maj=initiate(target,mech,&client,&reply,&final,&flags,binding);
        if(maj!=GSS_S_COMPLETE||!(flags&GSS_C_MUTUAL_FLAG)||final.length!=0)goto done;
        puts("PASS: mutual authentication completed");rc=0;
    }else{
        bytes=malloc(LIMIT+1u);if(!bytes)goto done;
        input.length=fread(bytes,1,LIMIT+1u,stdin);input.value=bytes;
        if(ferror(stdin)||input.length==0||input.length>LIMIT){fprintf(stderr,"accept: invalid input size\n");rc=1;goto done;}
        rc=accept_token(target,cred,&input,&reply,&server,1,binding)?0:1;
    }
done:
    if(server)gss_delete_sec_context(&x,&server,GSS_C_NO_BUFFER);
    if(client)gss_delete_sec_context(&x,&client,GSS_C_NO_BUFFER);
    if(cred)gss_release_cred(&x,&cred);
    if(target)gss_release_name(&x,&target);
    if(bytes)free(bytes);else gss_release_buffer(&x,&input);
    gss_release_buffer(&x,&reply);gss_release_buffer(&x,&final);
    return rc;
}
