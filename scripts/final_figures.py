"""Hình bổ sung cho slide/báo cáo cuối kỳ (theo cấu trúc trình bày của GVHD):
hiệu chuẩn (calibration.png), DCA (dca.png), ổn định 20 seed (stability.png), theo nhóm tên miền (subgroup.png),
kiểm định ghép cặp (paired_forest.png), permutation importance + ablation (importance.png), SHAP cục bộ (shap_local.png),
ma trận nhầm lẫn holdout (confusion_holdout.png), 10 dịch vụ bị lạm dụng nhiều nhất (intro_top10.png).

Dự đoán ngoài phần được tính lại đúng như src/dt087/model.py (cấu hình CV đọc từ config_used.yaml của lần chạy: 5 phần × 20 lần theo nhóm, seed 42–61 ở lần chạy chính thức) và được KIỂM TRA
khớp với 06_model/cv_pooled_by_repeat.csv. Chỉ dùng tập phát triển; holdout chỉ được vẽ lại từ kết quả chính thức (không chấm lại).
Chạy: python scripts/final_figures.py output/runs/<run_id>
"""
import importlib.util, json, sys

for _s in (sys.stdout, sys.stderr):   # Windows: console/pipe mặc định cp1252 không in được tiếng Việt
    if hasattr(_s, "reconfigure"):
        _s.reconfigure(encoding="utf-8")
from pathlib import Path
import numpy as np, pandas as pd, matplotlib
matplotlib.use("Agg"); import matplotlib.pyplot as plt
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, brier_score_loss, roc_auc_score, precision_score, recall_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
U=Path(__file__).resolve().parents[1]
if len(sys.argv)!=2: sys.exit('Dùng: python scripts/final_figures.py output/runs/<run_id>')
RUN=Path(sys.argv[1]).resolve(); OUT=RUN/'figures'
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":11})
spec=importlib.util.spec_from_file_location("d",U/'src/dt087/domains.py'); dom=importlib.util.module_from_spec(spec); spec.loader.exec_module(dom)
FE=["det","reputation","in_tranco","log_tranco","log_pop","n_pop_ranks","age_years","age_missing","log_fqdn","log_reports","n_families","reporters"]
def lab(n):
    l=pd.read_csv(U/'data/labels'/n,dtype=str,encoding='utf-8-sig').fillna(''); l['esld']=l.esld.str.strip().str.lower(); l['label']=pd.to_numeric(l.label,errors='coerce'); return l.dropna(subset=['label'])
import yaml
MC=(yaml.safe_load((RUN/'config_used.yaml').read_text(encoding='utf-8')) or {}).get('model',{}) if (RUN/'config_used.yaml').exists() else {}
NS,R,SEED,GT,TREES=int(MC.get('n_splits',5)),int(MC.get('n_repeats',20)),int(MC.get('cv_seed',42)),float(MC.get('group_similarity',0.8)),int(MC.get('rf_trees',300))
F=pd.read_csv(RUN/'06_model/features.csv',encoding='utf-8-sig')
D=F.merge(lab('labels_dev.csv')[['esld','label']],on='esld').query('has_vt_full==1').reset_index(drop=True)
X=D[FE].to_numpy(float); y=D.label.astype(int).to_numpy()
groups=D.esld.map(dom.similarity_groups(list(D.esld),GT)).to_numpy()
base=((D.in_tranco==1)&(D.det<4)).astype(int).to_numpy()
mk={"logreg":lambda s:make_pipeline(StandardScaler(),LogisticRegression(class_weight="balanced",max_iter=5000)),
    "random_forest":lambda s:RandomForestClassifier(n_estimators=TREES,min_samples_leaf=2,class_weight="balanced",random_state=s,n_jobs=-1),
    "hist_gb":lambda s:HistGradientBoostingClassifier(max_depth=3,learning_rate=0.1,max_iter=200,l2_regularization=1.0,class_weight="balanced",random_state=s)}
NAME={"logreg":"Hồi quy logistic","random_forest":"Random Forest","hist_gb":"Gradient Boosting","baseline":"Luật gốc"}
COL={"logreg":"#E8590C","random_forest":"#2B8A3E","hist_gb":"#9C36B5","baseline":"#1F4FD8"}
P={m:np.zeros((R,len(y))) for m in mk}
for r in range(R):
    for tr,te in StratifiedGroupKFold(NS,shuffle=True,random_state=SEED+r).split(X,y,groups):
        for m,f in mk.items(): P[m][r,te]=f(SEED+r).fit(X[tr],y[tr]).predict_proba(X[te])[:,1]
res={}
# check vs official pooled
off=pd.read_csv(RUN/'06_model/cv_pooled_by_repeat.csv',encoding='utf-8-sig').query("scheme=='group'")
for m in mk:
    mine=[f1_score(y,(P[m][r]>=0.5).astype(int)) for r in range(R)]
    o=off[off.model==m].sort_values('repeat').f1.to_numpy()
    res[f'check_{m}']=float(np.max(np.abs(np.array(mine)-o)))
# ---- calibration
def ece(p,yy,b=10):
    e=0; edges=np.linspace(0,1,b+1)
    for i in range(b):
        s=(p>=edges[i])&(p<edges[i+1]+(1e-9 if i==b-1 else 0))
        if s.sum(): e+=s.sum()/len(p)*abs(p[s].mean()-yy[s].mean())
    return e
cal={}
fig,ax=plt.subplots(1,2,figsize=(12,4.6))
ax[0].plot([0,1],[0,1],'--',color='#999',lw=1,label='Hiệu chuẩn hoàn hảo')
for m in mk:
    pp=P[m].ravel(); yy=np.tile(y,R)
    cal[m]={"ece":float(ece(pp,yy)),"brier":float(brier_score_loss(yy,pp)),"auc_mean":float(np.mean([roc_auc_score(y,P[m][r]) for r in range(R)])),"auc_sd":float(np.std([roc_auc_score(y,P[m][r]) for r in range(R)]))}
    edges=np.linspace(0,1,11); xs=[];ys=[]
    for i in range(10):
        s=(pp>=edges[i])&(pp<=edges[i+1]) if i==9 else (pp>=edges[i])&(pp<edges[i+1])
        if s.sum()>=5: xs.append(pp[s].mean()); ys.append(yy[s].mean())
    ax[0].plot(xs,ys,'o-',color=COL[m],lw=2,label=f"{NAME[m]} (ECE={cal[m]['ece']:.3f}, Brier={cal[m]['brier']:.3f})")
    ax[1].hist(pp,bins=20,range=(0,1),histtype='step',lw=2,color=COL[m],label=NAME[m])
ax[0].set(xlabel='Xác suất dự đoán (lớp 1)',ylabel='Tỷ lệ lớp 1 thực tế',title='(a) Biểu đồ độ tin cậy (reliability)')
ax[1].set(xlabel='Xác suất dự đoán (lớp 1)',ylabel=f'Số dự đoán ({R} lần lặp × {len(y)})',title='(b) Phân bố xác suất dự đoán')
for a in ax:
    a.legend(frameon=False,fontsize=9); [a.spines[s].set_visible(False) for s in ('top','right')]
fig.tight_layout(); fig.savefig(OUT/'calibration.png',dpi=200,bbox_inches='tight'); plt.close(fig)
res['calibration']=cal
# ---- DCA
th=np.linspace(0.05,0.95,91); prev=y.mean(); N=len(y)
def nb(pred,yy,t): 
    tp=((pred==1)&(yy==1)).sum(); fp=((pred==1)&(yy==0)).sum(); n=len(yy); return tp/n-fp/n*t/(1-t)
fig,ax=plt.subplots(figsize=(8.5,4.8))
ax.plot(th,[prev-(1-prev)*t/(1-t) for t in th],color='#999',lw=1.5,ls='--',label='Coi tất cả là lớp 1')
ax.axhline(0,color='black',lw=1,label='Coi tất cả là lớp 0')
dca={}
for m in mk:
    v=[np.mean([nb((P[m][r]>=t).astype(int),y,t) for r in range(R)]) for t in th]
    ax.plot(th,v,color=COL[m],lw=2,label=NAME[m]); dca[m]={f"{t:.1f}":float(np.mean([nb((P[m][r]>=t).astype(int),y,t) for r in range(R)])) for t in (0.3,0.5,0.7)}
vb=[nb(base,y,t) for t in th]; ax.plot(th,vb,color=COL['baseline'],lw=2,ls=':',label='Luật gốc (không có xác suất)')
dca['baseline']={f"{t:.1f}":float(nb(base,y,t)) for t in (0.3,0.5,0.7)}
ax.set(xlabel='Ngưỡng xác suất p_t',ylabel='Net benefit',ylim=(-0.25,0.6),title=f'Decision Curve Analysis (dự đoán ngoài phần, CV theo nhóm, {R} lần lặp)')
ax.legend(frameon=False,fontsize=9,loc='lower left',bbox_to_anchor=(0.0,0.02)); [ax.spines[s].set_visible(False) for s in ('top','right')]
fig.tight_layout(); fig.savefig(OUT/'dca.png',dpi=200,bbox_inches='tight'); plt.close(fig)
res['dca']=dca
# ---- stability by repeat (official pooled)
fig,ax=plt.subplots(1,2,figsize=(12,4.4))
order=['baseline','logreg','random_forest','hist_gb']
data=[off[off.model==m].f1.to_numpy() for m in order]
bp=ax[0].boxplot(data,tick_labels=[NAME[m].replace(' ','\n',1) for m in order],patch_artist=True,widths=0.5,medianprops=dict(color='black'))
for b,m in zip(bp['boxes'],order): b.set_facecolor(COL[m]); b.set_alpha(0.5)
for i,d in enumerate(data,1): ax[0].scatter(np.random.default_rng(i).normal(i,0.05,len(d)),d,s=12,color='black',alpha=.5,zorder=3)
ax[0].set(ylabel='F1 gộp mỗi lần lặp',title=f'(a) F1 qua {R} lần lặp CV (seed {SEED}–{SEED+R-1})')
for m in order[1:]:
    ax[1].plot(range(R),off[off.model==m].sort_values('repeat').f1,'o-',color=COL[m],ms=4,label=NAME[m])
ax[1].plot(range(R),off[off.model=='baseline'].sort_values('repeat').f1,'s:',color=COL['baseline'],ms=4,label='Luật gốc')
ax[1].set(xlabel=f'Lần lặp (seed = {SEED} + lần lặp)',ylabel='F1',title='(b) F1 theo từng lần lặp'); ax[1].legend(frameon=False,fontsize=9,ncol=2)
for a in ax: [a.spines[s].set_visible(False) for s in ('top','right')]
fig.tight_layout(); fig.savefig(OUT/'stability.png',dpi=200,bbox_inches='tight'); plt.close(fig)
res['stability']={m:{"mean":float(off[off.model==m].f1.mean()),"sd":float(off[off.model==m].f1.std()),"min":float(off[off.model==m].f1.min()),"max":float(off[off.model==m].f1.max())} for m in order}
# ---- subgroup: in Tranco vs not; reports
sub={}
masks={"Trong Tranco":D.in_tranco.to_numpy()==1,"Ngoài Tranco":D.in_tranco.to_numpy()==0}
rep=D.log_reports.to_numpy(); med=np.median(rep)
masks["Ít báo cáo (≤ trung vị)"]=rep<=med; masks["Nhiều báo cáo (> trung vị)"]=rep>med
for g,msk in masks.items():
    sub[g]={"n":int(msk.sum()),"pos":int(y[msk].sum())}
    for m in ['baseline']+list(mk):
        if m=='baseline': rs=[recall_score(y[msk],base[msk],zero_division=0)]; ps=[precision_score(y[msk],base[msk],zero_division=np.nan)]; fs=[f1_score(y[msk],base[msk],zero_division=0)]
        else:
            pr=[(P[m][r][msk]>=0.5).astype(int) for r in range(R)]
            rs=[recall_score(y[msk],p,zero_division=0) for p in pr]; ps=[precision_score(y[msk],p,zero_division=np.nan) for p in pr]; fs=[f1_score(y[msk],p,zero_division=0) for p in pr]
        sub[g][m]={"recall":float(np.mean(rs)),"precision":float(np.nanmean(ps)) if not np.all(np.isnan(ps)) else None,"f1":float(np.mean(fs))}
res['subgroup']=sub
fig,ax=plt.subplots(figsize=(10,4.5)); gs=list(masks); w=0.2
for j,m in enumerate(order):
    ax.bar(np.arange(len(gs))+(j-1.5)*w,[sub[g][m]['recall'] for g in gs],w,color=COL[m],alpha=.85,label=NAME[m])
    for i,g in enumerate(gs): ax.text(i+(j-1.5)*w,sub[g][m]['recall']+0.01,f"{sub[g][m]['recall']:.2f}",ha='center',fontsize=8)
ax.set_xticks(range(len(gs)),[f"{g}\n(n={sub[g]['n']}, lớp 1={sub[g]['pos']})" for g in gs])
ax.set(ylabel='Recall lớp 1',ylim=(0,1.12),title=f'Recall theo nhóm tên miền (CV theo nhóm, trung bình {R} lần lặp)'); ax.legend(frameon=False,ncol=4,fontsize=9,loc='upper center',bbox_to_anchor=(0.5,-0.2))
[ax.spines[s].set_visible(False) for s in ('top','right')]
fig.tight_layout(); fig.savefig(OUT/'subgroup.png',dpi=200,bbox_inches='tight'); plt.close(fig)
# ---- paired forest plot
T=pd.read_csv(RUN/'06_model/cv_paired_tests.csv',encoding='utf-8-sig')
fig,ax=plt.subplots(1,3,figsize=(13,3.6),sharey=True)
for a,met,tt in zip(ax,['f1','precision','recall'],['F1','Precision','Recall']):
    rows=[]
    for sc in ['group','stratified']:
        for m in ['logreg','random_forest','hist_gb']:
            rows.append(T[(T.scheme==sc)&(T.model==m)&(T.metric==met)].iloc[0])
    for i,rw in enumerate(rows):
        c=COL[rw.model]; a.errorbar(rw.mean_diff,i,xerr=[[rw.mean_diff-rw.ci_low],[rw.ci_high-rw.mean_diff]],fmt='o' if rw.scheme=='group' else 's',color=c,capsize=3,ms=6,mfc=c if rw.scheme=='group' else 'white')
        a.text(rw.ci_high+0.01,i,f"p={rw.p_value:.3f}",va='center',fontsize=8)
    a.axvline(0,color='black',lw=1); a.set_title(f"Chênh {tt} so với luật gốc"); [a.spines[s].set_visible(False) for s in ('top','right')]
    a.set_xlim(-0.2,0.48)
ax[0].set_yticks(range(6),[f"{NAME[m]} · {'nhóm' if sc=='group' else 'phân tầng'}" for sc in ['group','stratified'] for m in ['logreg','random_forest','hist_gb']]); ax[0].invert_yaxis()
fig.tight_layout(); fig.savefig(OUT/'paired_forest.png',dpi=200,bbox_inches='tight'); plt.close(fig)
# ---- permutation importance (group CV, logreg, AUC & F1 drop) on OOF folds, 20 repeats
rng=np.random.default_rng(0); imp={f:[] for f in FE}
for r in range(min(5,R)):
    for tr,te in StratifiedGroupKFold(NS,shuffle=True,random_state=SEED+r).split(X,y,groups):
        est=mk['logreg'](0).fit(X[tr],y[tr]); b0=f1_score(y[te],est.predict(X[te]),zero_division=0)
        for j,f in enumerate(FE):
            ds=[]
            for k in range(10):
                Xp=X[te].copy(); Xp[:,j]=rng.permutation(Xp[:,j]); ds.append(b0-f1_score(y[te],est.predict(Xp),zero_division=0))
            imp[f].append(np.mean(ds))
pi=pd.Series({f:np.mean(v) for f,v in imp.items()}).sort_values()
ab=pd.read_csv(RUN/'06_model/ablation.csv',encoding='utf-8-sig')
fig,ax=plt.subplots(1,2,figsize=(12.5,4.4),gridspec_kw={'width_ratios':[1.25,1]})
ax[0].barh(pi.index,pi.values,color=['#E8590C' if v>0.005 else '#BDBDBD' for v in pi.values]); ax[0].set(xlabel='Mức giảm F1 khi xáo trộn đặc trưng',title=f'(a) Permutation importance (logreg, {min(5,R)*NS} phần × 10 lần xáo)')
a2=ab[ab.bo_nhom_dac_trung!='(đầy đủ)']
ax[1].bar(a2.bo_nhom_dac_trung,a2.f1_giam,color=['#BDBDBD','#E8590C','#E8590C','#BDBDBD'])
for i,v in enumerate(a2.f1_giam): ax[1].text(i,v+0.0007,f"{v:.3f}",ha='center')
ax[1].set(ylabel='Mức giảm F1 (CV theo nhóm)',title='(b) Ablation: bỏ từng nhóm đặc trưng')
ax[1].tick_params(axis='x',labelsize=9)
for a in ax: [a.spines[s].set_visible(False) for s in ('top','right')]
fig.tight_layout(); fig.savefig(OUT/'importance.png',dpi=200,bbox_inches='tight'); plt.close(fig)
res['perm']=pi.sort_values(ascending=False).round(4).to_dict()
# ---- SHAP cục bộ cho 2 tên miền (mặc định bore.pub, c1s.su của tập test; thiếu thì lấy 2 tên miền phát triển đầu tiên)
est=mk['logreg'](0).fit(X,y); sc=est.named_steps['standardscaler']; lr=est.named_steps['logisticregression']
FF=F.set_index('esld')
TEN={"det":"số phát hiện VT","reputation":"uy tín VT","in_tranco":"có trong Tranco","log_tranco":"log hạng Tranco","log_pop":"log hạng phổ biến","n_pop_ranks":"số bảng xếp hạng","age_years":"tuổi tên miền","age_missing":"thiếu ngày đăng ký","log_fqdn":"log số tên miền con","log_reports":"log số báo cáo","n_families":"số họ malware","reporters":"số người báo cáo"}
fig,ax=plt.subplots(1,2,figsize=(12.5,4.2))
loc={}
LOCAL=[d for d in ('bore.pub','c1s.su') if d in FF.index] or list(D.esld[:2])
LOCAL=(LOCAL+[x for x in D.esld if x not in LOCAL])[:2]
_lab=pd.concat([lab('labels_dev.csv')]+([lab('labels_holdout.csv')] if (U/'data/labels/labels_holdout.csv').exists() else [])).drop_duplicates('esld').set_index('esld').label
for a,d in zip(ax,LOCAL):
    show=d if _lab.get(d,1)==1 else d.replace('.','[.]')
    x=FF.loc[d,FE].to_numpy(float).reshape(1,-1); c=lr.coef_[0]*sc.transform(x)[0]; p=est.predict_proba(x)[0,1]
    o=np.argsort(np.abs(c))[-6:]
    a.barh([f"{TEN[FE[i]]} = {x[0,i]:.2f}" for i in o],c[o],color=['#2B8A3E' if v>0 else '#C0504D' for v in c[o]])
    a.axvline(0,color='black',lw=1); a.set_title(f"{show}: p(lớp 1) = {p:.3f}"); a.set_xlabel('Đóng góp SHAP (log-odds)')
    [a.spines[s].set_visible(False) for s in ('top','right')]; loc[d]=float(p)
fig.tight_layout(); fig.savefig(OUT/'shap_local.png',dpi=200,bbox_inches='tight'); plt.close(fig)
res['local']=loc
# ---- holdout confusion
HP=RUN/'06_model'/'holdout_result.json'
H=json.loads(HP.read_text(encoding='utf-8')) if HP.exists() else {}
def _cm(m,n,pos):
    tp=round(m['recall']*pos); fp=round(tp/m['precision']-tp) if m.get('precision') else 0
    return [[n-pos-fp,fp],[pos-tp,tp]]
cms=[]
if H.get('n') and 'baseline' in H and 'model' in H:
    for k,nm in (('baseline','Luật gốc'),('model','Hồi quy logistic')):
        cms.append((_cm(H[k],H['n'],H['positive']),f"{nm} (F1 = {H[k]['f1']:.3f})".replace('.',',')))
fig,ax=plt.subplots(1,2,figsize=(9,3.8))
for a,(cm,t) in zip(ax,cms):
    cm=np.array(cm); a.imshow(cm,cmap='Blues',vmin=0,vmax=30)
    for i in range(2):
        for j in range(2): a.text(j,i,cm[i,j],ha='center',va='center',fontsize=16,color='white' if cm[i,j]>15 else 'black',weight='bold')
    a.set_xticks([0,1],['Dự đoán 0','Dự đoán 1']); a.set_yticks([0,1],['Thật 0\n(tấn công lập)','Thật 1\n(bị lạm dụng)']); a.set_title(t)
fig.suptitle(f"Ma trận nhầm lẫn trên tập test giữ riêng theo thời gian (n = {H.get('n','?')})",y=1.02)
if cms: fig.tight_layout(); fig.savefig(OUT/'confusion_holdout.png',dpi=200,bbox_inches='tight')
else: print('Chưa có holdout_result.json - bỏ qua confusion_holdout.png')
plt.close(fig)
res['holdout_confusion']=cms
# ---- intro chart: top 10 eSLD by reports (rule-abused)
DT=pd.read_csv(RUN/'03_baseline/domains_table.csv',encoding='utf-8-sig')
t=DT[DT.nhom=='bi_lam_dung'].nlargest(10,'reports')
fig,ax=plt.subplots(figsize=(8,4.2))
ax.barh(t.esld[::-1],t.reports[::-1],color='#1F4FD8'); ax.set_xscale('log')
for i,(v,c) in enumerate(zip(t.reports[::-1],t.dich_vu[::-1])): ax.text(v*1.08,i,f"{v:,} · {c}".replace(',','.'),va='center',fontsize=9)
QR=RUN/'02_data'/'quality_report.json'
_q=json.loads(QR.read_text(encoding='utf-8')) if QR.exists() else {}
_rng=(pd.Timestamp(_q['date_min']).strftime('%d/%m')+'–'+pd.Timestamp(_q['date_max']).strftime('%d/%m/%Y')) if _q.get('date_min') else ''
ax.set(xlabel=f'Số URL mã độc báo cáo trên URLhaus (thang log, {_rng})',xlim=(10,10**6.3),title='10 dịch vụ hợp pháp bị lạm dụng nhiều nhất')
[ax.spines[s].set_visible(False) for s in ('top','right')]
fig.tight_layout(); fig.savefig(OUT/'intro_top10.png',dpi=200,bbox_inches='tight'); plt.close(fig)
res['top10']=t[['esld','reports','dich_vu']].to_dict('records')
(RUN/'06_model'/'final_analysis.json').write_text(json.dumps(res,ensure_ascii=False,indent=1,default=float),encoding='utf-8')
print('Kiểm tra khớp kết quả chính thức (sai lệch F1 lớn nhất):',{k:v for k,v in res.items() if k.startswith('check_')})
print('Đã ghi hình vào',OUT)
