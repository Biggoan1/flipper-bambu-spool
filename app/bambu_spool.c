/* Bambu Spool Scan — Flipper Zero app. Rapid-scan Bambu Lab filament RFID tags (MIFARE Classic 1K):
 * derive the per-tag keys (HKDF-SHA256, Bambu-Research-Group/RFID-Tag-Guide), read the data blocks,
 * decode type/colour/weight/length/date, beep, and append a CSV line to /ext/apps_data/bambu_spool/spools.csv.
 * jd / FAFO Lab 2026-12-05 */
#include <furi.h>
#include <furi_hal.h>
#include <gui/gui.h>
#include <input/input.h>
#include <notification/notification_messages.h>
#include <storage/storage.h>
#include <nfc/nfc.h>
#include <nfc/protocols/iso14443_3a/iso14443_3a_poller_sync.h>
#include <nfc/protocols/mf_classic/mf_classic_poller_sync.h>
#include <string.h>
#include <stdio.h>

#define TAG "BambuSpool"
#define CSV_PATH APP_DATA_PATH("spools.csv")
#define MAX_SEEN 256

/* ---------- SHA-256 / HMAC / HKDF (mbedtls is not exported to apps) ---------- */
typedef struct { uint32_t h[8]; uint8_t buf[64]; size_t buflen; uint64_t total; } Sha256;
static const uint32_t K256[64] = {
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void sha256_init(Sha256* s){ static const uint32_t iv[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}; memcpy(s->h,iv,32); s->buflen=0; s->total=0; }
static void sha256_block(Sha256* s, const uint8_t* p){
    uint32_t w[64],a,b,c,d,e,f,g,h,t1,t2;
    for(int i=0;i<16;i++) w[i]=((uint32_t)p[4*i]<<24)|((uint32_t)p[4*i+1]<<16)|((uint32_t)p[4*i+2]<<8)|p[4*i+3];
    for(int i=16;i<64;i++){ uint32_t s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3), s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
    a=s->h[0];b=s->h[1];c=s->h[2];d=s->h[3];e=s->h[4];f=s->h[5];g=s->h[6];h=s->h[7];
    for(int i=0;i<64;i++){ t1=h+(ROR(e,6)^ROR(e,11)^ROR(e,25))+((e&f)^(~e&g))+K256[i]+w[i]; t2=(ROR(a,2)^ROR(a,13)^ROR(a,22))+((a&b)^(a&c)^(b&c)); h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2; }
    s->h[0]+=a;s->h[1]+=b;s->h[2]+=c;s->h[3]+=d;s->h[4]+=e;s->h[5]+=f;s->h[6]+=g;s->h[7]+=h;
}
static void sha256_update(Sha256* s, const uint8_t* p, size_t n){
    s->total+=n;
    while(n){ size_t k=64-s->buflen; if(k>n)k=n; memcpy(s->buf+s->buflen,p,k); s->buflen+=k; p+=k; n-=k; if(s->buflen==64){ sha256_block(s,s->buf); s->buflen=0; } }
}
static void sha256_final(Sha256* s, uint8_t out[32]){
    uint64_t bits=s->total*8; uint8_t pad=0x80; sha256_update(s,&pad,1); uint8_t z=0;
    while(s->buflen!=56) sha256_update(s,&z,1);
    uint8_t len[8]; for(int i=0;i<8;i++) len[i]=(uint8_t)(bits>>(56-8*i)); sha256_update(s,len,8);
    for(int i=0;i<8;i++){ out[4*i]=s->h[i]>>24; out[4*i+1]=s->h[i]>>16; out[4*i+2]=s->h[i]>>8; out[4*i+3]=s->h[i]; }
}
static void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* msg, size_t mlen, const uint8_t* msg2, size_t m2len, uint8_t out[32]){
    uint8_t k[64]={0}, ipad[64], opad[64], inner[32]; Sha256 s;
    if(klen>64){ sha256_init(&s); sha256_update(&s,key,klen); sha256_final(&s,k); } else memcpy(k,key,klen);
    for(int i=0;i<64;i++){ ipad[i]=k[i]^0x36; opad[i]=k[i]^0x5c; }
    sha256_init(&s); sha256_update(&s,ipad,64); sha256_update(&s,msg,mlen); if(msg2) sha256_update(&s,msg2,m2len); sha256_final(&s,inner);
    sha256_init(&s); sha256_update(&s,opad,64); sha256_update(&s,inner,32); sha256_final(&s,out);
}
/* Bambu: HKDF-SHA256(ikm = UID, salt = master, info = "RFID-A\0") -> 16 keys x 6 bytes */
static const uint8_t BAMBU_MASTER[16]={0x9a,0x75,0x9c,0xf2,0xc4,0xf7,0xca,0xff,0x22,0x2c,0xb9,0x76,0x9b,0x41,0xbc,0x96};
static void bambu_derive_keys(const uint8_t uid[4], MfClassicKey keys[16]){
    uint8_t prk[32], okm[96], t[32]; const uint8_t info[7]="RFID-A"; /* includes the trailing NUL */
    hmac_sha256(BAMBU_MASTER,16,uid,4,NULL,0,prk);
    size_t tl=0;
    for(uint8_t i=1;i<=3;i++){ uint8_t tail[8]; memcpy(tail,info,7); tail[7]=i; hmac_sha256(prk,32,t,tl,tail,8,t); tl=32; memcpy(okm+32*(i-1),t,32); }
    for(int i=0;i<16;i++) memcpy(keys[i].data, okm+6*i, 6);
}

/* ---------- colour names (Bambu swatch hexes; unknown -> "") ---------- */
typedef struct { uint32_t rgb; const char* name; } ColorName;
static const ColorName COLORS[] = {
{0x000000,"Black"},{0xFFFFFF,"White"},{0x8E9089,"Gray"},{0x5E43B7,"Purple"},{0x0056B8,"Cobalt Blue"},{0xFEC600,"Sunflower Yel"},{0xF4EE2A,"Yellow"},
{0x3F8E43,"Mistletoe Grn"},{0x00AE42,"Bambu Green"},{0x482960,"Indigo Purple"},{0xC12E1F,"Red"},{0x9D2235,"Maroon Red"},{0xFF6A13,"Orange"},{0xE4BD68,"Gold"},
{0x0A2989,"Blue"},{0x164B35,"Dark Green"},{0x002E8F,"Dark Blue"},{0x9B9EA0,"Silver"},{0x5B6579,"Blue Gray"},{0x7C4B00,"Brown"},{0xF55A74,"Pink"},{0xD3B7A7,"Beige"},
{0x8A8C94,"Fossil Grey"},{0xE8C020,"Yellow"},{0xA3D8E1,"Light Blue"},{0x042F56,"Matte Dk Blue"},{0x0E8A4D,"Jade"},{0xBE3C27,"Scarlet Red"},{0x6B0A1D,"Dark Red"},
{0xF5A5B8,"Sakura Pink"},{0xE6D6B4,"Ivory"},{0x9FC9E1,"Ice Blue"},{0xB8A6D6,"Lilac Purple"},{0x4D4B4A,"Nardo Gray"},{0xC6B47A,"Khaki"},{0x7BA23F,"Grass Green"}};
static const char* color_name(uint32_t rgb){ for(size_t i=0;i<COUNT_OF(COLORS);i++) if(COLORS[i].rgb==rgb) return COLORS[i].name; return ""; }

/* ---------- app ---------- */
typedef struct {
    Gui* gui; ViewPort* vp; NotificationApp* notif; Storage* storage; Nfc* nfc;
    FuriMutex* mutex; FuriThread* worker; FuriMessageQueue* input_q;
    volatile bool running;
    uint32_t count, dups, fails;
    uint8_t seen[MAX_SEEN][4]; uint32_t nseen;
    char l1[40], l2[40], l3[40], status[40];
} App;

static void set_status(App* a, const char* s){ furi_mutex_acquire(a->mutex, FuriWaitForever); strncpy(a->status,s,sizeof(a->status)-1); furi_mutex_release(a->mutex); view_port_update(a->vp); }

static void draw_cb(Canvas* c, void* ctx){
    App* a=ctx; furi_mutex_acquire(a->mutex, FuriWaitForever);
    char hdr[32]; snprintf(hdr,sizeof(hdr),"Spools: %lu", (unsigned long)a->count);
    canvas_clear(c); canvas_set_font(c, FontPrimary); canvas_draw_str(c, 2, 11, "Bambu Scan"); canvas_draw_str(c, 72, 11, hdr);
    canvas_draw_line(c, 0, 13, 127, 13);
    canvas_set_font(c, FontSecondary);
    canvas_draw_str(c, 2, 25, a->l1); canvas_draw_str(c, 2, 36, a->l2); canvas_draw_str(c, 2, 47, a->l3);
    canvas_draw_str(c, 2, 61, a->status);
    furi_mutex_release(a->mutex);
}
static void input_cb(InputEvent* e, void* ctx){ App* a=ctx; furi_message_queue_put(a->input_q, e, 0); }

static void str16(char* out, const uint8_t* b){ memcpy(out,b,16); out[16]=0; for(int i=0;i<16;i++) if(out[i] && (out[i]<32||out[i]>126)) out[i]='?'; }
static uint16_t le16(const uint8_t* p){ return (uint16_t)(p[0]|(p[1]<<8)); }
static float lef(const uint8_t* p){ float f; memcpy(&f,p,4); return f; }
static void hex(char* out, const uint8_t* p, size_t n){ for(size_t i=0;i<n;i++) snprintf(out+2*i,3,"%02X",p[i]); out[2*n]=0; }

static bool csv_append(App* a, const char* line){
    storage_common_mkdir(a->storage, APP_DATA_PATH(""));
    File* f=storage_file_alloc(a->storage); bool ok=false;
    if(storage_file_open(f, CSV_PATH, FSAM_WRITE, FSOM_OPEN_APPEND)){
        if(storage_file_size(f)==0){ const char* h="time,uid,type,detail,color,weight_g,length_m,diam_mm,variant,material,produced,b1,b2,b4,b5,b6,b12,b14,b16\n"; storage_file_write(f,h,strlen(h)); }
        ok = storage_file_write(f,line,strlen(line))==strlen(line);
    }
    storage_file_close(f); storage_file_free(f); return ok;
}

static int32_t worker(void* ctx){
    App* a=ctx; uint8_t last[4]={0}; bool present=false;
    const uint8_t want[]={1,2,4,5,6,12,14,16};
    while(a->running){
        Iso14443_3aData* iso=iso14443_3a_alloc();
        Iso14443_3aError e=iso14443_3a_poller_sync_read(a->nfc, iso);
        if(e!=Iso14443_3aErrorNone || iso->uid_len!=4){ present=false; iso14443_3a_free(iso); furi_delay_ms(120); continue; }
        uint8_t uid[4]; memcpy(uid,iso->uid,4); iso14443_3a_free(iso);
        if(present && memcmp(uid,last,4)==0){ furi_delay_ms(200); continue; }   /* same tag still on the reader */
        present=true; memcpy(last,uid,4);
        char uidh[9]; hex(uidh,uid,4);
        MfClassicKey keys[16]; bambu_derive_keys(uid,keys);
        MfClassicBlock blk[COUNT_OF(want)]; bool ok=true;
        for(size_t i=0;i<COUNT_OF(want) && ok;i++){
            MfClassicError me=MfClassicErrorNone;
            for(int tries=0;tries<2;tries++){ me=mf_classic_poller_sync_read_block(a->nfc, want[i], &keys[want[i]/4], MfClassicKeyTypeA, &blk[i]); if(me==MfClassicErrorNone) break; }
            if(me!=MfClassicErrorNone) ok=false;
        }
        if(!ok){
            a->fails++; notification_message(a->notif,&sequence_error);
            furi_mutex_acquire(a->mutex,FuriWaitForever);
            snprintf(a->l1,sizeof(a->l1),"UID %s",uidh); snprintf(a->l2,sizeof(a->l2),"Read failed - not a Bambu"); snprintf(a->l3,sizeof(a->l3),"tag, or moved too soon");
            strcpy(a->status,"Hold spool hub still on back");
            furi_mutex_release(a->mutex); view_port_update(a->vp); continue;
        }
        /* decode */
        char type[17], detail[17], variant[9], material[9], prod[17];
        str16(type,blk[1].data); str16(detail,blk[2].data); str16(prod,blk[5].data);
        memcpy(variant,blk[0].data,8); variant[8]=0; memcpy(material,blk[0].data+8,8); material[8]=0;
        const uint8_t* c=blk[3].data; uint32_t rgb=((uint32_t)c[0]<<16)|((uint32_t)c[1]<<8)|c[2];
        uint16_t weight=le16(c+4); float diam=lef(c+8); uint16_t length=le16(blk[6].data+4);
        bool dup=false; for(uint32_t i=0;i<a->nseen;i++) if(!memcmp(a->seen[i],uid,4)){ dup=true; break; }
        if(!dup && a->nseen<MAX_SEEN) memcpy(a->seen[a->nseen++],uid,4);
        furi_mutex_acquire(a->mutex,FuriWaitForever);
        snprintf(a->l1,sizeof(a->l1),"%s", detail[0]?detail:type);
        snprintf(a->l2,sizeof(a->l2),"#%06lX %s", (unsigned long)rgb, color_name(rgb));
        snprintf(a->l3,sizeof(a->l3),"%ug %um  %s", weight, length, prod);
        furi_mutex_release(a->mutex);
        if(dup){ a->dups++; notification_message(a->notif,&sequence_blink_yellow_100); notification_message(a->notif,&sequence_single_vibro); set_status(a,"Already scanned this session"); continue; }
        /* CSV */
        char* line=malloc(512); char b[8][33]; for(int i=0;i<8;i++) hex(b[i],blk[i].data,16);
        DateTime dt; furi_hal_rtc_get_datetime(&dt);
        snprintf(line,512,"%04u-%02u-%02u %02u:%02u:%02u,%s,%s,%s,#%06lX,%u,%u,%.2f,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n",
            dt.year,dt.month,dt.day,dt.hour,dt.minute,dt.second,uidh,type,detail,(unsigned long)rgb,weight,length,(double)diam,variant,material,prod,
            b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7]);
        bool saved=csv_append(a,line); free(line);
        a->count++;
        notification_message(a->notif, saved ? &sequence_success : &sequence_error);
        set_status(a, saved ? "Saved. Next spool..." : "SD WRITE FAILED");
    }
    return 0;
}

int32_t bambu_spool_app(void* p){
    UNUSED(p);
    App* a=malloc(sizeof(App)); memset(a,0,sizeof(App));
    a->mutex=furi_mutex_alloc(FuriMutexTypeNormal); a->input_q=furi_message_queue_alloc(8,sizeof(InputEvent));
    a->gui=furi_record_open(RECORD_GUI); a->notif=furi_record_open(RECORD_NOTIFICATION); a->storage=furi_record_open(RECORD_STORAGE);
    a->nfc=nfc_alloc();
    strcpy(a->l1,"Hold a spool hub against"); strcpy(a->l2,"the back of the Flipper."); strcpy(a->l3,"Beep = saved to SD.");
    strcpy(a->status,"CSV: apps_data/bambu_spool");
    a->vp=view_port_alloc(); view_port_draw_callback_set(a->vp,draw_cb,a); view_port_input_callback_set(a->vp,input_cb,a);
    gui_add_view_port(a->gui,a->vp,GuiLayerFullscreen);
    a->running=true;
    a->worker=furi_thread_alloc_ex("BambuScanWorker",4096,worker,a); furi_thread_start(a->worker);
    InputEvent ev;
    while(a->running){
        if(furi_message_queue_get(a->input_q,&ev,100)==FuriStatusOk){
            if(ev.type==InputTypeShort && ev.key==InputKeyBack) a->running=false;
            if(ev.type==InputTypeShort && ev.key==InputKeyOk){ furi_mutex_acquire(a->mutex,FuriWaitForever); snprintf(a->status,sizeof(a->status),"ok %lu dup %lu fail %lu",(unsigned long)a->count,(unsigned long)a->dups,(unsigned long)a->fails); furi_mutex_release(a->mutex); view_port_update(a->vp); }
        }
    }
    furi_thread_join(a->worker); furi_thread_free(a->worker);
    gui_remove_view_port(a->gui,a->vp); view_port_free(a->vp);
    nfc_free(a->nfc);
    furi_record_close(RECORD_STORAGE); furi_record_close(RECORD_NOTIFICATION); furi_record_close(RECORD_GUI);
    furi_message_queue_free(a->input_q); furi_mutex_free(a->mutex); free(a);
    return 0;
}
