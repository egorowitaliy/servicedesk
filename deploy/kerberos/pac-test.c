#define main gss_check_main
#include "gss-check.c"
#undef main
#include <assert.h>
static void put16(unsigned char *p,uint16_t v){p[0]=v&255;p[1]=v>>8;}
static void put64(unsigned char *p,uint64_t v){for(int i=0;i<8;i++){p[i]=v&255;v>>=8;}}
int main(void){
    unsigned char b[80]={0},sid[28],original[80],client[14]={0};uint64_t ft=0;
    int checks=0;
    put16(b,2);put16(b+2,20);put16(b+4,2);put16(b+6,22);b[8]=2;
    put16(b+12,2);put16(b+14,24);put16(b+16,28);put16(b+18,26);
    const unsigned char expected[28]={1,5,0,0,0,0,0,5,21,0,0,0,1,0,0,0,2,0,0,0,3,0,0,0,4,0,0,0};
    memcpy(b+26,expected,28);memcpy(original,b,sizeof b);
    assert(parse_sid(b,54,sid)&&memcmp(sid,expected,28)==0);checks++;
    assert(!parse_sid(b,19,sid));checks++;
    assert(!parse_sid(b,53,sid));checks++;
    b[8]=0;assert(!parse_sid(b,54,sid));checks++;memcpy(b,original,sizeof b);
    put16(b+18,18);assert(!parse_sid(b,54,sid));checks++;memcpy(b,original,sizeof b);
    put16(b+18,65535);assert(!parse_sid(b,54,sid));checks++;memcpy(b,original,sizeof b);
    put16(b+16,27);assert(!parse_sid(b,54,sid));checks++;memcpy(b,original,sizeof b);
    b[27]=4;assert(!parse_sid(b,54,sid));checks++;memcpy(b,original,sizeof b);
    b[33]=4;assert(!parse_sid(b,54,sid));checks++;memcpy(b,original,sizeof b);
    memset(b+50,0,4);assert(!parse_sid(b,54,sid));checks++;memcpy(b,original,sizeof b);
    put16(b+14,20);assert(!parse_sid(b,54,sid));checks++;
    uint64_t now=UINT64_C(116444736000000000)+(uint64_t)time(NULL)*UINT64_C(10000000);
    put64(client,now);put16(client+8,4);assert(parse_authtime(client,sizeof client,&ft)&&ft==now);checks++;
    assert(!parse_authtime(client,9,&ft));checks++;
    put16(client+8,5);assert(!parse_authtime(client,sizeof client,&ft));checks++;
    put16(client+8,4);put64(client,0);assert(!parse_authtime(client,sizeof client,&ft));checks++;
    put64(client,now+UINT64_C(6000000000));assert(!parse_authtime(client,sizeof client,&ft));checks++;
    printf("PASS: PAC binary parser (%d/%d)\n",checks,checks);return 0;
}
