"""Portable bounded normative-asset review regression.

Uses one derived golden owner row, checkout-relative sources and the sole
checkout reasons.vstd. Positive native gates cannot be skipped. Fixture
repository/census transport is adapted explicitly; source readers, review
builders, reason parsing, transform, publication and recovery remain native.
This small fixture does not replace full-estate qualification.
"""
from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import inspect
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zlib

import pytest

from verifier.runtime import namespace_manifest
from verifier.runtime import package_manifest_migration as migration
from verifier.runtime import package_manifest_refresh as refresh
from verifier.runtime import package_source_profile_carry as carry

OWNER = "vstd-package-polish-assets"
SOURCE = "src/verifier/standard/PACKAGE_POLISH.md"
OLD = "sha256:b53d02d669d9992d0e5a0296248711182ba0e22242230e9fe572b174f90a07da"
NEW = "sha256:423dca064d8506341f9c617efcb0e87ceea5ff70e88758ff740f8058e1c1a425"
REGISTRY = "fe535de4c777545b425f03b472b713807917a70378dcb7f27854515972b2f364"
LEDGER = "331b91c04ed942df8333eb264bf1eb6884065ad53c218f10a5d7c88438dffa57"
HISTORICAL_LEDGER_BYTES = 30135390
DEMANDS = {
    (SOURCE, OWNER, "obligations", "ACTUATOR-0.1-command-to-effect"),
    (SOURCE, OWNER, "obligations", "ACTUATOR-0.2-response-and-limits"),
    (SOURCE, OWNER, "obligations", "ACTUATOR-0.3-feedback-and-interlocks"),
}
CLASSIFICATIONS = {
    "ACTUATOR", "ASSET", "CONTROLLER", "FINBOT", "LEDGER", "MARKET",
    "MEASUREMENT", "POLICY", "PROTOCOL", "ROBOT", "SENSOR", "TRANSACTION",
}


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/package_polish_asset_source_review"
_HISTORICAL_SOURCE_BYTES = 74998
_HISTORICAL_SOURCE_ARCHIVE = (
    b"c-p1CYj@n{ku~~Pu$&L39DtNaS+T{*tVL6l&51;6NXnU<a26Zv21!`mKo8I@nm#%I{Z#F`JOy+s&O7gyL}qsb&$X_*cKyF!_1$#ubJf*%b=B?ltFoDu-E8l}"
    b"(eYo7emuGPaQ^P}@~7R!?5o#b{UN((+f}hBoBFQmSJ|?hek$*)Y}wB1{^7d0ZhqG1WS9D!Z0G08t2fWGX}h4G&H8NexnIrn7ukzRKK#S}B%^O#H-kSOOtR{8"
    b"IbWBnDqB5N**D+Vi+{X0`tVaWtETg^t7h5lQ`X-8QcYL=E`DD({Qc{uujcee`a)MN+rD14-BZ@lOuqSMH@l(-&Z@g|JzwE(S>59$({<NX%_@6ryH9m<pUvuy"
    b"o<YAnq|p^c->$o9Rp1vNj;?;1Wb%@p#^2KKJ3MSRJ8ONF?&jq^KfSB|XH5^A;oaAbu1wZcv<dW-vYS3s^ceab2H-EwTKaf>+pp@?dPU#pm({dhR1K|dbJuqC"
    b"kSRTm{^f5BAM9p7RP^uBT+6<%`ktP#$}#D>q5YrFt6AE~0<XENr!?-nuA=Rrr>?q|zSYsgR#msCo0<kSr5`?J%dYxdSC74~pDfhwb#uDPsv0Y^?Ap(jtg;^^"
    b"{d&%m?5b5sBgv{?>FG^5r$0>T7qkNO>{&&#kwa3h+J(NBHg;Z4EB;M6UC|#V@gPjHTbX>C?`}q$Xm2lcYP1;-)%4Q@>rj<^URLXlM)L9OFK6d}J<HlAo6)k+"
    b"si2v(Yx@7LUh(PRQLmeZ|5;|dhE;Y?$Caji%&X5!nrAfN`g2v-zUA4xx-X|sJQCfp;=U`F4|FN`Kvcgj=k>IvU7BMZR<yfUyd%%!4O~6+*{sdz(AfsbnU<;2"
    b"xat+1%scvUfko|TUPar?pJ;4X;hf7=T9!}qmL`5%^IgR~Xcx;lZ8N>0N$=I;KdqX6O?%z8-K=h8!bgp40`2W;`jD;4PdLrD?Yf!q9qsBFO_c6)J)`xY6}>BU"
    b"B8M4|E2H18Y18EuvfkGXHuy<~bhn<*vqep7h2Kw0TJQFrr%ku(Q&lZ_mdmQ-8?PdSj^*9FzJH+WO`}*=^gj(fwY|dwoAu(B&L#a9)}Mq3eHRb!dCSWtThqxX"
    b"n|peo4r?%FSxJ{NcKs$lpIn^2Jw3UYm{8%JD0E14mHC9qZmph{^uq}@VZyVO&7!?a8$ffS?WJ+kH>Z66raZztyQOo;53hc$rfaMS-IuCfuIRum<et%8xxeo!"
    b"K9X@%C5dAl#!Wqg=pF35y@SS0!iauMyR&-e+V%Ydi)fJ$vl}d$Kfs@uet$Eo@9ES`cC!<`#v;vUVWqE0i14AU?;HC2s>Kl2P5nRXO6EbUTB&%a&&pNSKI#g|"
    b"al_T63s@{F-mAJ_kl<f;cO?tIBOKo_^<`HtN*W6Nf;X%q`Bl>y<fF=`by49&m|B#B`S?)rFzJoqL8N+U&?Fz_Fw!JwrsXYfG0lUe@hYAT6^A1FX*)?2v(S+D"
    b"75+XshxD+1P1>QWf8#x0FV=I25E=_VxGL#>u{NPMvdCW1FL$#`IiM>4e5o)DJ$f~tD3*dU=8`4jyl>Me%bxBA&Nr(a-y=J-eV)m;{V>~(_VG3S6OC(;(ZM09"
    b"Ps5{Kp}m^U*E60nj;#EQ=5p7y3v4D2l`bbqc9!p*3Nt^wvShR}*NrGl-6_)yB04d&_O`FO&o=NS2~!$g(?$u9m1~mYB*R&&<C@d++xcf&0(ow(b18H#X)SV="
    b"q&@$C%X&~ANWxs?&*;wSs3)pNCj6Vp+oRKW6PF&O6ld$HUSEDN*$eGs_E09B);5(6xMJI8xn8{<9xm4DbTQ@ks`_@b53(C~b;o*^q)9!m`pqAXRVJ?^Z3qk$"
    b"5kT^J5za%{C>Rip+(JEdJ#F*6^6AiPc}-Zbtz5OxAEOlLceA$`9xDr4BRWy5e($dSmGp4cPjFOg+MyB$9xr2~Ni`~+OV)$sY*zEbNQrE&D!uQ%>UudR{5TvV"
    b"%#uVO4Te=ahKEH7gQq1Yu~fQvr=QJg65z6fG+$R_X5#fKmm!{Lvi$$_tDc5ayvkNx+4Re{qb=JpVcHeC3CT8jHF?JJOEoT(Dz<-4qxGkK>$YpdN8tG5#l^|l"
    b")oV6JR9~s4u1M0|@kP+TvtW}|^Wp4f$GooDqMbqM(4Tr1dn_3*PTpReT>f-(aq^!ZPcKg1gw-;;BD<Zp*cD!2nZMdGvX*o}-yfZwzCF3Ty0OQ-J->K=banIb"
    b"11Z2aC;oIbgxJW!)m=T%i5i&fbfDH`1=87>%6Q%W<jdkGcXRQl^k6nXNMMM@qw$H-A<0LVnI+U<=|~d5q!IzAM?fwRAAZ~xv7Yg)WSi0u?^cyrwJ!N^C`b#D"
    b"B)ENARms{V%M3GY=nrgE@}}y3%4#?5b%Q10W8w4AE4N}JNe>5njk|TPhkDz>A0M5)Iel|<b#ildesyzv{+`^vtDB!+>B{p+Nj%=ye3xXHVw&(>C~@{-Lne=a"
    b"OpkJj%SslX9*qr?3D0(0Ql5)Nx^Bcg%z}BSrn{KpynGW~jR~|+$!~XOjhCh4MS(qBvO@%m(QfAMSjw5DCC&)XidL>GT+E7Zse00s#cSGAyO3@f(rD;rE=n<N"
    b"d3tQc#@|;YmRKT9tBOr5F>%D&y>3)zy4fyTGlSB+t#BMk1~t$Fbc}hXE0VXjPj2?J9J){+tzS>c8|wK8lxB~cRfyf9Kd7*zi@)w+nvgj_BBEb)e9P#xq;;O~"
    b"={WlE;oa%+(GTxV^mI%vPTrr=jlH6qnl0H8j2>mOndDaaWz<UucN`<iGqDfpzvrR_9_l4uIQA18_Mhl1wezZML~PRyU9aeIRrF2OLnPTYr^VItgDbMAd)7ob"
    b">6A|mnHM?T22xzSV=bMyMLB0DnHNA8O`lGurl!k0owt00%!6#6)W1s(7JUa!Gp*TQdAjB(LlC+b#ZG=6|0Amw(634MtF1A1OAC>xvx37V5Y>>k@)FT-RrhtT"
    b"=Z_7UnQpDQm3p{DnA085AK&OqZ{(LZx-%Ao+4vR?2;0sTTUHW`3Ga7FF)wecdGCTh`I<8Ef;NFxv}(wbC0Q%hT3?m(XwKiZv!~qDPsV<4_B@;}nq@D?^5Wx}"
    b"p2s`H4%8gRPx|b|^?LvLi-Us{RKPJwwzSJ~ww`tE<O6-DIy}1Q_H_Ps7KgBBF#^bF+6DRK<m%}3jPJ+Drmb-|)m4!ghIz<*?ACnLrc?S0y9b9*zsav4U8tdy"
    b"a)#4Q!lmK354PD&N^$97*~3?Inbp%~H>@&g^I+M)o4~@rd|_*umR+J5qEOk~D%pmfmbdksWFSkn8gHiG+TD((965XJpU_^>W8D)aIe!P6lP)m?aX$8-cn5-s"
    b"$yXI7OGmchhbNN2@|AwIzSa4Vwb)m@<aAB&qk_(Dm02jWnAf)*J2K^M55Y%{3Ca0iN$}CPMD#$F@bRRV_4&1g%~rAk^fIW^1xXkPHc~INDr`1nZheT}KF6l0"
    b"zGI)>^d%`a(sG3yZQj&5?}nM*b5bB{K7(unH2uI~Ns*JZYh_3GZ<nRLMmc0D_i#AHU*|w%2a}bI3jT&h%~)<!9eYX$m)f)Wd-r_)**W^PVmbS{t>LFFSupXb"
    b"n60t>vMV&onFxSE;D`qGQ7rdCbd66CgwXU!O%l4Y9#PSG^(>*w&vg3fm{$_o%GnQPgT9*W(Mq<Tp*7?{!f>Mz(lsidOb%t6HqOP#&!;DUO-3bIPpXvs)y1ru"
    b"uS#)V#B3_r%H|{7&1>J%T)Zwm@pf~>-(f9cGgC*)4CA_kOM9ndRY|A<*))M#voH!KtjoF?EzsjbO&5rtOe&j>E;%x6?zqJ#Mx9+K+TH$<MP6620gFG(RDkN5"
    b"W%uQhZqcznLB5Lcc3Y|MpjOUrG|2U>Z#br0C5KugXJWw0oB2FRun`hS<IQovQ`j={Tn>+ng3iM?(2eM3=1<nEq3c-v${}YOH#yk!ua55C2MlE-OhjdwuP$L#"
    b"jTDf{h2ZI84a);ots8TPNm%-Fjvg&?zVV@OI0r9jQ#2x&;K7IUCq^;Xv%IgCxXlfF4LGE*q5YimjlLye@kzIqHJY4b60ZYO^HcTIn>dp1iNsBDO-ws#^1Abg"
    b"#=z(eOD1<x+!Jh%Sal^^`@`>uokH5Ogsz~|QVj$6B6fGPv$E^j#|(FyEQj_EahPhcq+jX0MT1F*1@YJrz#+9ML4cX3Rf?gX!P_E7gl~}q2Kqy~fXg+a2$nj4"
    b"<i~99X>U4w#9KV;%15?LB*uQ-Jd~d+U$<F7|Ed=-AJ~1ahkk-2pg8uMeCtzOoIXho&gz&La;d_`EOJI94Rg2k=t*h{4%`F1PwHCogzd!I%|jkaWI*ofsiR@$"
    b"!GdrD!opQ|<kGc|G(-gFL@bF-Kyn0k{6mlsv>-L@_HPyP0ZU#&xu7z3an1U0ZKm^e&vuqMzR=&FXoYYt<y66}BXvDhGulOon&UNT>{%_5X>&c3>n`Tps_gD7"
    b"xW?@5+t&5)92d(9qm=Jx-i6I_`jjKaETGxZVsrSz#~(Nqdh+Jx^6H43Aa|(hJ2(maoZz>LBvHpUo-$gw4|Eiu<gnY}GmYS6daVk!mixzYnVIk_Ib3^NuVB!~"
    b"nj*4Fzr3fTq(&Am<e@|a8o6M1FwEH_c9$2MprIMxFAa2(y~373$%6Hw5=%K}1FD^`)qiK1Q(*k$h0W&>P^uNSgcB_ZEB7I0dm2mlc$zDdELV&WXzZn4xp8Y!"
    b"Eq!a<!`y<tOForbAwyq?e5pf?(jr>;ImOZra{uQ`z7#3OHhk6Zzhi&m=M4%1;gq>6W%0U_(%H@agUp}HX~&1^TrwSJ?Ml-lJO6Qce)f!=Q#L_3HDKl=t`r$u"
    b"zmV|e9LujYAD~$Z);x!S|KaHJGS6P{zpon(KFe|6$A{{@AT2tzl;tGc7Tq`Tm3#tpZb(yUGE@^#bPYtdiHI2dL`?Plm)ZOJ2V`1U>`0!W(1(%?{6*7FdUKPq"
    b"Bb`nESUr)TtdR%P)gViW<Fh2P>Q%2s#pjab5#6YReZ1^}t%*lc5F|vF5W}KogQZU*Ng^}!dwiX~xy57mXyQlm+&JcV#nN4#gPnSdf9BbD1zpr^=i}Ae;=5-V"
    b"Z=Y-xR3W{YLlwD&k)ySy;Skp{yV(zH2P{ZElVd2Fs%|)uLejJ0F>v;W<AoNqlk478kL<aS#n-inf#5S;eO=rYIqe(}&q!7*S~jm9Te|&xnyb4z9u0}Me$H_b"
    b"*J30~D-O^=FCZIBA_m4Q$(1E-9%S3+{p4))DvDuvx6mbO(aKj3GW?@wD@hjt(n}+G@bB<ec$@emNt6dV1)oS2aH51~rc(+6&XZXBP(LVSveB^pxX2-4?JnES"
    b"=A<7(vyDl7);$M|A&vy800)Z?rHnWI{vD6yx=F$VDZL&>O-fH|K2yCX4+{F#HpwE(H|J;K9$Oki9Xz$)LaKPf++`o5Zp8ed8C*AJfepX{;=8159zTJ%YQ3l|"
    b"bb|d3mMd*NS(=Rpx*vH7)FZPMr2Un1YRLid&@mGn9TEjHo&tIYQG=RK4I4r-s)7%Jt{3h~%bG}z4I4GxD*DJ6xTc4~%yU17?3Y=*N-ZMwePu~vmM}U(s^Mv^"
    b"*n(zbD>-K=uutc%;_z|9qF|2nEo<RHzRY5j7I~pnq3_55Q|i#-6Cxfkdk;99M~+aY*ePr*>dV=kX3qmACM{Oc-W47HQWlNz88F!_E6*w+OR6AKyIi3-%MyVC"
    b"mG!L4NFQJWT`c4*LsUS@Xtpo$t|_+=+adjS`lf%DBOy=w$;Z1N$AXe&@2YJiNe(%|%SJO#+mAlySTrd`gMO%I^k=rsOAGnZnU+N{`+Tr*s_Y;!R7Z#|kE(@r"
    b"h5VKNRZiLZ*B?qoxJ<W`cN$JFJVdO)>S<5I?^vPSbOhU=Smc;gyKARN>XZrq!GWQ%$$zU|so@5-rbUUX1!8+*+FYOAV@Wi3YLdt&qhC6-gO=T{=bvbV7@e>5"
    b"Z9C(jm5S}#3UPG)3JdlL=a=4{T#@M<)<|q<_VM^KtvnmUjtO3b0MpkN7gh;y`X*1fKY%#otRO=zcZU242uVBNrnbX@lHeo<@YRV-F$Oxy@^jOv92>Jh1!NBm"
    b"iKD>CQvg<o&2aRI7|CoQnX_UCppncBInVR5UP!P3p<c=EvYx(wU{$PhWe>4l)HK(*L{d%oA-eDjGzDy}FD)@cryQRs_Dq3TDPxWXXaUX4agMncs0-Wjh3OM_"
    b"Y)wzet+u?v>1vSw*I&iF;dPUcR5NkaWO#Hw8n%taRf4KktFp{|Rpfz%4@0CcE+5XDN66!C)9E8YYyJTsF4-_bf5=aBoGIIqY~5@D??^;gj}{{N7N~G})^FfW"
    b"!%86FXC?*Dg?}_va4V@LnI7lBGzI2yqm~gA>bJM{MUK>U^rEt_ECIE#HR7;D%R0&Ik;szks25QMn#E1ZIj5x7E0f0SMpUudtB|N7`{B!qD#uYNS8{#Hjh2Dk"
    b"$iNI4cE}6vi{g4s(L^g=A>>HJ0ty34mmE2BT#m`b$%l7Gf4g~masK}1&FPOE4F2K#;~6>b=N~VQ8DH?>{Nid74B80TpnV&xUD`E?Waxn!nz7<`V<;k!1)YQ&"
    b"-m8ahn3r)f)<vF)R@S^JglHkvQv}f(Sxu;kBxh5E7)m#J$9#)4NXY8pGq6Y+9N|Fa;<lRM?9NHT=xJa;FDXCh(L&RoHeO^FCc%#Jtl+90=e+U+hO&^7>oZB="
    b"C}NBeYH8}d!g6YXjj^rG1LWb>o`YgleYu`KAVH;Jn0_OLwyGHCMlxP=-60DdGk`HWnpyVLH{cEt?k5QQuloV0TGN_#d*GnVDzfz1`Nnm)tAE9g%=ldNt9H3W"
    b"1Z|~W8e7}^G%NzUgeyfRNy1DlL*By&@)c?Er<#4qCc0oZ`nP`aI@@{iEa78uK*TrK$NUSn#9_9x|BT~%q+gau3-Kw#24O47rt+K~Err=GxyRWDW|R9MUBx(-"
    b"&w$DRt~w))sdtTyAyLCJ1UiUj?%uVW$~RL+0WJ?fEBXuJR3K^#son4?gkYi(U>1G0GcjZ92A?pVp*4sq|2KZWUW%k*zeFsJ3H=`*mVT1!I{KpPnC$mF7~a-L"
    b"yXE?34eULmWj%P7K49BaR@Tu|3Jsst<$cpKm_F^6syJR2`ZwpeAX5c8K;Po~aU);y`7O$ht(lR66BDTch?nHZ&dX=<x<i@rMPgG8<ID_U*})bU2SGq^jd=;O"
    b"Q}{$D&7PQ?YzBiT<tfQET&5_%F;NXd&{nC>=2AtcpsBlOKncsRba9c!EQj8shaJqus9-uJaj#OC2Jl)`To7ncgUM4zKzIx>hv2c-(4e51Bp|Qi-oD4SDRyzO"
    b"G}Q^yLI+_&4+$AW2Rx%=B8V39+yWUm6KZAgRnS02$#+W<xorr$h}swof2iEFIv^;Lk~TyU2^w3<Rf6MmuvNn<V5r9NO}-IH8!+1S=w~_@Kn$tTRDP}m<e?@5"
    b"5;Uw})tYEXbRGJ3ay<EtMsiy+9FbHSxyxndCjc-LG3AoQgHnMMMBB|^5!v{VXR{P@o^3Zq6#g>&3|0VrG=BubPAt7A%Sy<Sr39ZC4(;qoZGVN0kKW_J7Yu7Q"
    b"6Zid|+)2dSX!eo<?%Bq(fIPiUyn0tVCUgaM0iD!WU$_wo7H|(kKDgAPBL~T~>yVGvbAxpdYyIvHxCo68NkBxBb>t3lKna`vQ1%Z3Y=0VA#TMM!8y?9WhzO(("
    b"xx64_q`|c0uwU0bNf47v5*f%d4poYC#g-Og&w>Ti3atnt!>uc~`JQdVckEsLsd_|&&(N7>FBhK=qOk|pF`#jhU`Y$BB{rwQtWEBTn}bl*sT=}=;IZm7J4c`9"
    b"s`fN|!cJqTl)`7E47q5cgG;bX7!5{Q1t(z!BL>T~o4pm3V7f7E(PG^l4M@){8OZ4|pr+zb37<fzYG`rDIQK1UWj-(q9WVd0$higT1<H$Cqb|3Y*HY!iSmXpe"
    b"A@huFBS!iojxABBUJg0ymWGcV17e0~ibb_(k%ts*zT`>Vk>9BWJ$L%b7+@Bkl#}inA0~sPe?5XH9DG+uxrk<IXJk92+BvINs(XbZwwz*M;G;mVcRp25qOH^("
    b"mO2Be!&9lRUk#X~(qS@?k}M}6fq2sj0D)%D5>_{j^^=5|HS@i5yRPRe0Rb(g0+09d(9m%F8#1*;m*85MoJKiDErBIAqcJ3o9n1q*$rN%am5WjU$pVTW`%GLj"
    b"v2|CEt!OQdi+GujZQKqQH+5-|Y<~f^qh%nm*yS8HsSx%7LISvQROvlaal_$bwo>Kwur`)YhoY}x>+)jET#Z=NX#mlXyVEmZMWezPkZmr&q9`rmSh|4bY;hTx"
    b"=onZlB*a<J#TWFWppnlQrrst<fToNsDU`b^6dY7^Ns+!3IV13iDy0>+SR0QI?OZgI6~L|=$<Y1b4}ZwsN<c8hxeHBB-lObL{2ae-LsY5lp2f3c)q|#;HG*n_"
    b"9~sE-vRsqolHA)fAK4HER%;@7L(wYo14uL#=bRffc`ZjyUkkOw{#2G0o6Z2ArrCHdGV5L}fSz95Lu*<1LO;hr5wJJs85!;^@5-fCQ1O%1DATK8Huq9fD#83!"
    b"i(_#H_qpUSR6a?prB_jxOC&%F(nOs6G6+%Wdo{o)5m>>8TLj1}W;cUH?v;eHKb<ay9wEzLN`1$pWP>YSIA+2&$UOJ!#<C9LetVGbH_`;Jvk6Y`jlSb1xZo(Q"
    b"gp+V`d3B@!4R+WjG7wH;(>KV9>?=#6AXX-UD_Vs1X%Q;HeoG~B_>I_)<o9kjAnR2qm^7IEU@Hn=)J|;{WZy2UDR1~sWE^Ej^Lq|wJ}k2RZ(m8y`0}Ttg8t)K"
    b"u#>Z7CL_`cL(5+t%ql(Fc7yc^5SDxa9?QWDc;J2zW9?-89Sw<p#x*|jtBpg<`&@M$o#hw=Qw@T_-4z3iymaKa#fFj(5-VLxsYsxO<pg?e2q!%_UZ>6O@9%ph"
    b"9Q2J|Np4{cDK_0OcDJrRoRkoyVQA2REJ5RoHz#Mu=WkBWe!PjVM5I#`=3RN)A<XI3SbRvxRnV{sE(u$@76C~HB&2?f&&3pFXP5kt7G4ekb_uBMe`1V&L5T3q"
    b")AF)?rurhg(1VbIGZI>;w0sR}qvtQbQM!SV?ij}0dQsS(6T2^$B7{;oKuUzS<J@7cb`I2X@@H~CuG`_{xx~Q$%(=(+UFmK_u{hVXLRJxwsj^YEg&Hl5TX~?1"
    b"41n$)hM|VMMA&JfWg;ai$&$<TtfSIAg?)5o4*`9Rc`;d!5GkU2M2AEy8?l=n*0fwjnm%lA_-x^fa|}w6L>|kLsu9VbnvsYqGn5Re9mv1nfDa?X%$g{;q~^L&"
    b"J=SMHNd{v>@?av{8Ji<_dt)oruGfkkc1UQzvv!%_&0)9(Ap6qj-b(GYh4TxSDu!DCi^k66-~MuX_U7M<7rWm-pLn&0{q=zV`b_LFHSGDgETQQ`LQwG4I>rIB"
    b"1y}G&RVwCT0U?wwxpi~hAednVep0&tZ<aN<R%p*@H9~RuYcT-zmJZ5KFl{*~I@XzdStEL7{|Uw<*=EDV+e!5v5?;}410&q6j0)j!w*I>^ey5!CfqTMy<s35#"
    b"RhJ~!I2G?q{|pF7+<zI5X1ub=oAZ;)8>=<@+ax4X42sLo)|a*!9Dx8wz0$NX@T|p(OrHd;)g7{IpjKCSsI6Ng`R~X}5lMrb?_i7FMzVdzH5nqr8ALa5-<``s"
    b"@wq#i^Cz8jadLV7?q?)TX!|YjCoaw4qy<^_C~*)G6y&>>y`aOBAdsm!$bV6OVq}9HD)@5Y1O+vAdGh|~?CSK`N+(Evy*dAIb@Jx*zsZ&T_t*c%4rbAIp&I<("
    b"WxpIrc!ULj&1(r#EXJ(9y8{v!zP6kTkL{E;I0kQ}sgB5Ltb{S73>o87+2s<DyuI}f#5vQ4(K9V0{l#g2b8~!t_V(TB@zunm+`HMwkwnsn_ie>-s@#0a<oM;`"
    b"rrpiOsZ)1dN_;CzD;D-ZQN{-1uDGO_eK;{w(orbaq|(KQgGsgEI2aJ&`!ADbmTBhO6oZgUFjA{-0NX*{gyfq<@(0eV!bIS~nxf`neSHh(Wt{zHGc&_mHlLTv"
    b"UaRQ&d6M<<i{#or0XbwueLh0uSfxdd$BcFGW+F$@PsTuXn57(cFH`5lTZd|dVbZ0yIw!3NOiEY6sFo)4t48`<D^v}R8_u`M8;`_uN{6qBVfsT#64@-xk0R5f"
    b"*)&1VD^jxpp^fCcZS{1qR_zKW&NB2dq7LPNz@wzvM8G0{%{it}!t-_m0Wl)b%5`na(I_y^*ZhddWWr%nAQ!;Ng_#v*C-R?)zLt5@{EEmfae4ZlwDOC>a6Sc4"
    b">LhkJ@WPAozj@&P?#n_*W{Om@QCL#Eu#K1P`|>LWgiXV@FyUEo^_&LoiGk!MyL!UXV1@oEnV3pTwhx6+47E2ro^9b4EvdY291#^vW54zT8`!<qdZ96k5j%{r"
    b"B3KEWJk_iG1182z9tqB9SR3J()0IQ>)7z2E+Y(Ap6c^93cp-pxDfXK9ZcLbp#yREqE;_DA0F=p@Tp$B)Vx~`|4gCNr&(C=77<qxm@4GVNjXFb09)+2egnb8z"
    b"$b3*yXjKDPm=GMdwA6KT+9>Z39o0@nzVDUNAnAcka4)O=_PDzgh&%PuwZYy|@v{{*mYZP@OHL)5GOP&WkWtJrsO-J%sm<p_DovGS$huR8whq-<^Cz&5q>mhw"
    b"4FWIGVJ=T(tH180=t^<BLWU)mJd0I-4)_c7SFCCSrBF>%V&E)K3TINR*22*o%2h#||5q<t&>|R<UKUG%izj4$nsAj!^U&62Ti6~B&bRDmD<sMMIh>|qlsdh="
    b"!NoSsq%a-0Vn$!%j3%=d7}r7FH7g9%$NW}xEv=@kZbEDWATbMNUF7rt-P9xV!srWgx(y28+rh;!UJd2~?GSD_)S{k1bK)6SEO!+V`XMq#%<(bR)NBS0CM(wC"
    b"C^YPJXHcpEz{aeiLeYSNGu=U>Cw-~M*eMbFHD>E&?Xru0+PpsH$mgr|6n*x0GVTPKa788r>53H#vrw6%)#L6D{`bzwe_frNU7r5%?&Rj|=>5qh8I&ixi`gIS"
    b"NyRVp>mI)@<ky8&_&wWI@*r`FS+S-N4Q{o7;FNhwuw6(U>C9$NbhqiOpb!9LXR`2rXAB70LXuMY@)+f7C^Qo=7%C`dRT?3k3Jx{e00VhYC0omorPZpdZ`THt"
    b"vnPoWXh=>=(K5?R``ELJpi@96*Ff4{d0DKg1*iW~B_z%2M|?_F4HvT%p=MrX9~&d<9vUw2aY=AdD?6dAA$8?aa&&CAp2Kiu%o*pu?ZBEBRrh8(vhrn*%e;?K"
    b"5v_ULgIe(b2o^4}>65C2bSpi;cc>$z`Sf1pGOLt)D{vBaS}aUj&sg{pK0s&ext$YRpn})(LE@#jenO<773p+(^zxd><`C7Al*O<0Lb?BHAlFl2L<_Fcm6i(I"
    b"<AsD2Sr(%%@PtUEWtbv56H!+M=YV-NNEp~@!d^0>D-q>H3si40d+jQi)O%zr7s+~3gc1gjRhnw71t27?qO2WNss%cJ4(FL9fNEpBprxPzEx3Z7tN2_1<c=8C"
    b"jm&i))A7o^7$vbZhJr6W`21I?Dq*`ts=a0*3v;N(6I+zbOAD$_30Ty<7j=_9<5OzMK-A2ov&O&MMF7{xEo2PhyeW!FhY#1q<2kHw=xzN<qjcm%vB{7o#DP&6"
    b"0`0j&cvT?{)sWC-nF-78jow^WrJ8r>hu5j!a-VW$lBv745!Rt@G+~dPi+!lrhh#DhZkApQMf&=8IACQ`!zGF=wujNN538CdAri{vjDmBST}o8^H4U}n3xzr|"
    b"X43+toh2?gIn`~dPTY9h&nfDD>rx*kAY%iAOhH|NYHk|<A0j!5tfd7%!tgG(t4&TMF)?CE5b=<h8rh8)<h$5wVLSxy1Kq4?<r$j<jPmpuoa12_<L_?H1Ug_9"
    b"vH!hub$W7f^Z%S&oRhM8mM5IEz!P99T24T94=RTgyzf9EE$trARJu8d3KQkzocO?QU@j}EY5J?5zlk7h7^si%p`Hk@b7ng-@iNeBj5HJ}AVVt~211p6VvqF|"
    b"S80+b7tEF^-ykHisyC^YK$1+sT0T^Xp0bf~Jt~@TzU5Tsp>o_t&LmUj;Al#Si&=1l!1m*Fwa|W_{nFOT=qd)wsEUSVHPSqwF<~PP6<~ZwzQnu4@^=9(kixG$"
    b"y}GME8x39+v)H@|x^%cKW40kaQ~UzHTE4rzXH<j-D$kOi!8D<F>y<_#U57pJ1t)bB6l7%50Dx>tszl#B7s?@tHcP~QxCZf+YT)AUo+SWe(5mIbt9V1C<|#4E"
    b"x+QJ7B;;mgmke(dl4nk?nWsE<!eUtb&G~xmfaF7G1(`ft`MdR;WW*dIS|WtI*^e7O-&^(hIxE`&8%p5G^8;q3KZ8YbD!1Za^#PA=d)Pq3l00Y{gpG~LT`b$K"
    b"^7^5Cj6%kq7*VOaKNH@tn_zBD+*M8z)X>jbi6ylWk$ZBN^Qd&Xd5%XvG7+Rg8O>`x|KUGQj<3YKk}rsDG%Ty3Y15EbT5F)Va>H}W&k!l69R!n4_Wu0M$-6xJ"
    b">FDC@L~Axq&VJ4`4A*M~h7p-)MdrXc_SpLA+2z&I+40HE)!#mxyx|P_#mObT@#yOG{Ol&=KQ!ZE#<bNZ+>0}ycKDe_Np<>G1?En=^5WE8;GmPBSm9|?Q!$51"
    b"Ss@jDAqFE5x;0a|vzgcQuHwZJSJrP4@w7X}yu&3gZ1$=oyg2{i{3_4ho}SVFOK?h06;c*f%@0yO{qGy|dM3Nsd(DM<z7SrOIv|{CPG>S$igrA$6oPEH=-B9i"
    b"rrmxl>(7dzC#$pUD}gvl$)>$KVH!6J?ToA^^4po`acpTCD`$4=!a^>tP2}**Pzg**czkX8U7K@S8~7)QO>#h_sL@&bkvp>mH<$<%m3M<)4`h)lgWT7>v2&|`"
    b"F`yg@P~hJ6Q=Qb_o@lmZS$A%U4C+UfvOdu@a5P>Nn4Y_y*=Ukv3o5G6@6iC;xth`=KxXe-7iz@09Gup@vJx?RxM*;r9`qRl03bp)?3={4PK0wDfE{JdauzBT"
    b"(H?{z)Wu4vta(AW<YVQ*p)FMED>DEzq*dmP0*CQIk#K#WehxE_<ycm#^cWGd!)v5d*^dJIx0gigfj20i63~cpHExG}r<urOObSdD!&2~=2C_3_r#)Pt-n4`S"
    b"&aGMrU&D=lo$bG}GKKizpe~Og7q2rb|G7CMQTy}B&0kM1P9~|&gihyg<Y<X`!DUX}uox!7O7>qBw@=0QdA5J>vOseCzN=>r^m_UHyC6RKc=9C>9(6Ff%4|$X"
    b"MVs0Q{s(hB_-+ybZt42?*I(<nQXq9;CoSjeK6|mR{1LGHJmz3UnGEs8K_mZ4_KxW=(uL!~(+oFFaxVwpX<AKSrN}XaqhuvGsi+H!#PsrvALsRBVDi-RQ;=bC"
    b"!2zPvKyZ_;G>mvr^K`RFlkoAnJbka`yhwZUAxIX3_$1XyZkbAyEF|`q4^KV3G^i>?Gs7I27YyKSSn;R=6Wp><FnRsc&{cJ|&%SatR|Ka(=`s1?=<?*|`26DJ"
    b"hA}quua9JT{F#q*o(zVgH*e_B4!-bWe`48H`_|xdIxmsI%M1X4OZDuBtVFnSp0oGvK%rZXXe-0_^P|N0FN%Zo@uDPy?N@<CanXKac*4_1a)njBRHz7@umg7i"
    b"=#eyaPm5owvhFqPf};0mV+_Ix9&NSW0586O$sSqdu%;I;UeU>XC_mRNhq7=L{`8%Lp~_jgl-&}H$@kxjHzDfZ9`fp7;~599wmsuem<nm;$UIw>QB;~hD<G!?"
    b"9b${DCBl#F{G&Lw_vF@VmV6eQ5pVoPzch)xO=7N}4SBf2YB(Z`_ys;$jhH}dSvVxC6;bUu*)@nOp|5krtW568MLmDI`SR$%WR3B)eWjw%*?nH^C%Z?UH0*$I"
    b"B!N~#Ow6(gAM-+r*Nf-7FD8t%!|%u-Ec-0hL^`_xf-F8+Hg(FOHO<65o~Cix8f6iO{z%^GR`slP<dBJY<#R*QRlHF7(~eG9ph>B3i(eio9)wt%_1xJ&X__5)"
    b"cVH#)+5YzjeiUp8$r~lPw#r^S|2EIQ|C1cu7f?_L4B%+t2#*_QY@AtBPz-1h<AjvJ<i(4ZkR;i!*}+64{)<0-A8&!~<qRbjJWFntGT|?ggnFS1^v8^@4i;tt"
    b"7{oua3pq&8K|3Q^@+|uY*~+X`{*k>GeVP4(e^eAjhW~w?>3{HFCrV>*^ycWp75AX|N5;ec2j<Dskt!vfSGFUwd8R*BJK*Bv_@|TOzu3<Y=zmpTZO%2t8))(9"
    b"iSi(m!6*N9a{Li)To};HZ|Q%$8J7X~Q$SU3)XuX>R7QMe=|sVtEs`}}C=-hgM_wNk#1AJw9sPWIesT1UU%mf={^$E-5(K%Hrk2w|V|7NOYNk(xR`cZ9D^Y@b"
    b"s_n)fA7l*iKK`49I^jiNJl}kC#ggxvZ!-Qjon8D3=jo4F-#_x2{E<dC;U5ISuCwB}Dj#GF6v(32a+W51s{V{;=nnmH>)@HeMDF5*4&R^ob>;`9VD}%turhxf"
    b"&7A3W<HPaJ&AHnZu{|4Z6e|H%TaG$<`K?<vk!Xml>g-3JF`of;MfIGaXb07q*^}`4fBPp63|Kx(Zj%FfvA!@8^c+dw1aV{rlR*X!$paHC&khagYV-%F8xO|V"
    b"mc^7}4BJd$ueq!5fr~+v8>z#t)Vf3U1DOq$4~jljIWJLfrz^4l-3yu|*T0gaWFc7aq+W9<r!~WdXP36|OOq?YP6Y|tYW!KI1q){&f7Lm~FlB#bYJ39u;orXG"
    b"*<Cktt(TP(TF9Z)c=;<H_V?M&Ao_ui<Pbg6lOw^)2t3du#Pa+5L2kyJWwRXOXWGGyH0zG)C@!{QkRd6A+$<NXu~vhDK6)ln|4%RIzI@M@V1KejC9BbS@QQT<"
    b"@5mpsKfRbJ=5*A)NK(YueRFi8XBWZ&YFao(&-sRij#RekNAZa}MxxV_zORw^k$q$K7#!pAGY-+%%;>4oF|K<lRK>&c=sGaU0(Y0$oa7M!<Y5HCT8$zh$%G}*"
    b"C;@(~{H;R@??C5;c)+;5fQ7R~t%nLH!=iWsCDn<TJ6z8K&4<?8b5+=8Q@Rb99M6+8r0d=qASfGhH-O{GvxUD|g0+1^=Gp^i!(izL_^gHxOd9D4PH7Xj2PAjv"
    b"E$!x9>K{#3V>0h^r4|bLP$oCju^MkhWOx~(V9Cl1u^q45uragb9d%(no2XR@qHucF>y&EZn}&{E^CvA@;Bi|Uo=Pjd#IWYMbl!I3>pt~oNpyz8R;M%D0x}+*"
    b"l7CQUYpE_F%V#XPPdmYW73;3Ffr^Ec=83Rb9Zskqqm7s!2u#dd452Zj-3p{*fmblb&>q|Me5M?N1Aqj_T?)hD->zpMqmG@XoX201H(w+?iJd&Ktd<<zgPQk)"
    b"#wSBuuS5=HOiP0=1>waoX+hK*9prA7I1>~+5T`!ke&NlztpXo?`A;SywLJimdW2LS!<yl?lD@Z0JYn%EhRP)0CANA+0=qGeZqM@!q1h=P#>uZxM&^mIp@14D"
    b"5>q=st?39?PwLAQRTDG(i8o?E;h{Ld{!_hNR-V=fZ3PfoU9=(_k5bupSb9+!F=xlC&$rT3qAU6oG&iq>odgrgrAA;_=9Zi$ufoog3v1a!31Vxt`lw{myN1nC"
    b"r6F!K_I2Qqnxq&4<ryxKFdt66ANq!LTzmlzab9&YoW$ovoJUaocD6eZ+I!zW<M=>a;%zLkR|Z36625J<-I0<fk4dYIsoKtKXrJlSJgl{t;WhAz<Rg+?-lK)Q"
    b"imeF#1<Q2jZjsO;C~u8aa?C?&6xV|`Cf0AL{Fj)WUyoKHkTBPZKn%+wQe78-C%`@E67e#bS7gB7BLlTTyPW8fPaWw~D05kgcOlY>49>8ALaz8IW|4gUX~pDD"
    b"f+`X^VSUJU4q^}Pgs6^JRZN_y@4AVIQrKEeqEziF5B|^4j8(u-D@7$H24=WMXqhIxkkB}>0=19kBOl3``drPkiOttXGq7Bg>^Jch`I!A{DEsmraFN7D+9NEM"
    b"2p!ou6vGe{d*ax9-cN^kTtulSK}Zl#XtgM{5g<UuhkUG+*Mhk#oq<a;BO>ZTd~Q*d4XlAwJ|J_<l)~Q8PfRmoCbkQJm@_maoPmSq^d@VOq%0E6Q-}$$oWaYv"
    b"Vit8jgUUOz+EjqsD-9Qb>Og<ILbJTYd!{bR&|T0@LS|xfFMyh}N{n(<+s|Rab!f#(QlGBT!FMCV7p=SX?5YLs4mT2n+C~p&c-`ptW`mTpifr#$n_Ky=rs&k|"
    b"_Sj>|wFlF6yY4l6d?t+epF=wnuJ_;%C+adNyhzSwsP9ur;GI^L%KuT}w_7M2)h84`11a0o(I{oB)AE`%WWG$k1^q<Q*)k)bM%P"
    + b"S;Q?MG7gfswFA_)x#)Yf}Z"
    b"2-?e`9Vmv3aGNvIkWC#L_~Lf%#%}MFl}l?D;;aW!snbaoH-U{}190KgMT}|Pb!=O~7Tf@rxkV{UzUK%$FYyWWH>wmg@2Q;rG*w20Ps_OvP_NObFy~Nf9(xH;"
    b"yYc=|YK<Fn4aKq<<BNc9P%?{(Vf43B=di3~jRLkv%hnjY8BT{Dr^ZgBpnvq<Y7ixGogknqU%m+?e;bj?QSA-VaduRB{Ff{wr@heKAk1=rE#Xu{)lF+_0wfK<"
    b"-HY=gpA8o&Rr&2I@iwwcrl29`M+6HB<QVi?&12D);SPh5Wh<ixU=~~0JRJ@z#<^ao`^?MA2@mkh)7!1hnL^XHRh3wr$6MV?&sx)g5}|@J5m~jqtx2-4+I0lB"
    b"v)IsG4KQSuV!sOg#MJ;i7+XE25<BaUx>-&lPcmSr{P8)n*vJRTzaa-?;46dZM($N;CfR4tr5ojo-H~s-pDO<RH5|uGJ%hJBW?wxUZ$LJ9=E1~zQGa<L2Vg|8"
    b"Hy*^8+zVND{Ci)Tdc}g2S|!&A*IhSe`3OWJovr~UJ75r%8-`gBoi9l$jwZZKDP>@o2x)zjh>7Hf%&9Z+?;0Pf1%5nsD1ZN&Q&8$lB`XPVZVtODK+Z@2!?;HT"
    b"j%rwIX)T>!oUR$^Cf><5HP#yCghTg4mp^vawi5;hF@N0z<n4B~1?;y3tKHch3&{lcW>(^UL`l4{wW@oqNr8+{gv*JLV#xi+)v~U1c0KgEcr%G5$J(?#b{2`B"
    b">V6m<2n}8>2Q}&-Ck?^}P+y~UDdPB9S50YsUTdxo<K!q8t=6qLl%ZLm?#Zwn4_sQs1$jeT+6gjf8-)cY5ci-0L7F0f!~=NKLj+4!u^NQg@*u=Z^7%{hQL3jF"
    b"XSP%_-9X=Low-cF!SS{YANH1lARIIt7s18K)6FjzkYw4=vb^SH4iqfH^pWH%_ZD<xaNXzyjK&85uH2tgi~9zR4?>HyRR4njn^Lfw2PcuzxP?}@h#;3O^$G$l"
    b"b#;-6+A%4Hms47%8)2N=E2R=+#{LPZeRaJW^uc0$IRF{5mIxoqMEQxSgY|CqX2>d>)__4r2^gXfx<LMu#HPdgCB&_Uz2A$BS&4=yUkME<5MIVO2qnrhbA$Gq"
    b"PLwvTt5z?ym@670ly_SZc2XB+;fNtPHitYuGd2Nz8cES)re|DtYY_IaBBQ2}paYQB8j{curIsS$*9S;f7`!@+gDcKLU{n<$R@U_3p+a)Jcg)}dvtiX|+YD_w"
    b"{^cD?zgarUQB=oiAmxVqc4b!uU~<?^7i1>GR9abV(Zo;g^lXV<J$8hg)xF3O(4SadN!xUQ657Mq$qrXN09#L6N4wp|VR8*PZ3%!Q38KrY1Uq)zm5;(U$Y=>A"
    b"$${-KNn_8wLU7;vcBf8A8?CwRD`BhI#V@yA6l>3|Ozuz?#>U^TFrO&i2Wr@zc#zf&1(FC5zDpcUMc~X7I>)bop?E|+N;zWx7y_n$Ley1Rax1W<DS(L09fWIn"
    b"3DZ<Va~h>@iRMJ=uAMCIT!O5SMJc+?mR&kn>JlW@6r(cZPG+F*$35blRp>UPyE3AzM=vEuz<MhNI-E1{%L8;+pJ3d9Xoewc(KAJwfVAB_Hzo;m!PE6*@B=GX"
    b"VPiKqR3mM;%05wGGA>>5-h2+ZgwZsrITn{@xVZH+E{FTqdqsW?16y%W6Q~+%-A5Z9S`#43KcNNh$|nQK@e$(CTfq$I)l4aK+*KIlI@6}|f0^*T(Gg9w^VuYT"
    b"vXgm?{CF8^YYU*H@9JrytqWBtZahz7bXvj6YEAGU1cjjH_hee}Y;cj31W$SY4DeNohSw2zD0RX|bP`VHgv^)yZ(mJ}L=^7}um{LjuRXkO(0S3wn)_h(c+S@%"
    b"1Cr@ER4!&8?$BQ`n3NEqpQWlr<t$}p^OkEZ^AJk4JY?$k$X)@6P6t_~yLovZn?aKi;gz(S$P4|AonJyQ`(~Bu@phAtD>Na|i-X-4j;^s-%1k>b*4l)o@w6oS"
    b"Ks*fYlVBdXbNHH8G3U8+k{T_lvqXE;OxjCWn!chwYjnalF9gnfpm&qO$HF;30)e=8z%P<v;qM^%=FZ3=FA!m)Nog<IiO5C!1>26EA`OQFzyMarLu7!^sT+H@"
    b"Uz3@YPYtMjy`)LhCvqyyR*D~`5>B<x<`0dCW|*kV%kJTSf~X^KqAki4<#kF$GU;J*b*b?J+M|)eZc-~?>z%GsAXALROyzNNYXY3dgl=dD4C_<SBU%5nxaGMp"
    b"o~V&L=U-`%j4MGG=$>O)QdtR^h&XTP^+P7>i&xT5R-OE0)6l#PlR;m5h1{JdWwgvsVqJ{WuvO%kQwZ%Sk`3D4B4Q!=rr3nK7qV+E(29XV1mLwfGXh0FqJ~5)"
    b"nA9$fGYSaTc;eLS);HVhx>{0!)hoC2AT{Gvl?5Fr{`~;Zgal~h^H(;JQF$f&CB51jMU_OoOP(N?M;4&ip>zSz2vxgQ$-uu(+ZULE2B%jdE1QuJZI$Xlcni_*"
    b"rAh@UqwU?r(Sfhp!q{d8ZrZ4y^!uZWznom<S_}c+KLM}B_~?v81cxhw4vBdr$&Eli)m>yygPcm2H;NG?^FR$BJ8cAkAo#pcM5dcBN5%?zHegk@eNm8IN#kqP"
    b"1Kx{{k?<?Y%0AL5$QgsPsI{9ZZYGk`3sMnJyV<!`F{X+iJ<S#-4D%k)94QIWYLH$Up(}W!<`9EmbkdW$7t5{bw9jPe=%nc8{3a~^=2NK1^s|acTs+31ot;*j"
    b"Nr=jab%_2YRRUfqonGMA=M9&{q)0<a*}4BMV@$=ANZLrgv`=;>*2QR{nKculmrHY9=Y*T0`J-;kdjt@J04gF^nou?%paDjWv3Ywq&KiKTqxV8#+-FE9VNMyU"
    b">|lhXPTf7EsL?Kskd&Seyf2q2oPQimh``_j_5=Qs@@n<jOM#(6#3<cDVBsom)$twJB;wJk^pI4)c_0v}AfX1b3?)*Dfk>myDdg+~UpxZs*dV>cwevQI3{s}s"
    b"Qj>Qf2;}Q6oHJs`j?6ZeBJFBW#~^^2b-Z-JuInw`B&Idn^s$Q(!ZSC)OAxDEKX-pYhdXi3zMxaCoAq)gYZ7C13=iJ(#nxJEZ=%)b1J5G#h4WrEBKHcX9Zw#G"
    b"ryf&_SGAsotSx+N6A`MJAEwTj7@n&k|7?QjM%vBLKd=Ghp`>N3L#G>KGAdWDuhPL(?nmvYa}{D~CRw-GZzO-}UkjlCkLNST2^^s-bhW)ZOiFy?heE1qGTn<T"
    b"Fsz&5qjr~16C@@&?)KKNH1-|~nGM(?OQU#WWlcex27e&UZ99-wLYs)2Y3?@7b*h4Ij187O{Nd?P2vp#s8@gkIs(jv&b*BqxC*E$ga2d$mt9fOyt9gKu_9m7M"
    b"b;V_+sSC|uc_Yi9^Mq*8cVM<rspDKMd8||oj9*dL*A1E!kzd1sCfNFlFYPycPd5L?lsURU!(PME-lhkrC5X?Eh6?MR{FP~Cel+Y@Z>3=6Jy=8SpZfOVMA{p?"
    b"JNlcJSs3(5!V3<kOU|mhfeK2_wN!AxnAN8goyG3dK#7DSyV*|>Y%nmUHr7}SZ=-eVz)NOvItdBcK6~a2668JeG_jQE1Wp_RwIn{+OZ0Q<;9R=EU-uCS;o`&y"
    b"g`!8B>=EI}C<=M-kW|)FcLjboQLAlH-#ed-?6>?FA>4H%a6Y#KtA@t&fM_JHh<2U#&R@5q{td=P%|1+MySz;*VeHXh4Gq_0bBQDvZp*%w(5f~96v1NlMCL`e"
    b"+Wb6{Hg1i2u$9=ZhY&|8YB6RI>_g!5v@C+BLC>Vkti)Ld0y07~(R<cNFk|O8o4L1fM*ekMPIlCPanJc01CLzFBe8fECaWC%{-ReSot(yun;`SRC!wBs)Tq{("
    b"d?ddcmK4D~1N553qOk$7l$8S@UH9l>Y+Q1f_)e+FQ{~=H>Hyo_Fc(5-POqDx2Vkc7pyz@31>TwLOD@1hAXg?VD7begZ+<+vkgU_i(b?tEF&8hUEP?|^Tn`vq"
    b"2h;1U9xEo_G;<*Ky-P%wY!w<xD6JUR^_Y)5uIW)<6}1)Cg1cm|%gRT$^fLKJb|j1&>JE&u?xUjoVL_=DQOa6?Wm^jPMEn=lf`;oUPli;rGGoPB8z$(nV~nqa"
    b"@As6p7V?QJ$Of<4_g97b&T@(<7)q!AkzGBuiQriAt)`a_Q<X^XSy@f-r3e^}PQ$Z<cOQglmNORPm@nTwelM?aq5ag9??#4kzn0rB*?aHasx7Pa<;a_@8&*NA"
    b"L7wd0;f#fKhR4SU1@~xs9>S@5hK8vpvw8YpJ+YF};j;u&iyb?<Ev)}oPj0?Ct-Fl8u%rjS_O13GvtF9`2KzyCy2&I?7(mJ)_UWgleZ($H&#XHQ#V!UZa_Euv"
    b"aoZ^34)Dnl-dUdH1U1m^5hVV|>enfGGT<R*^QV$EQIZ-n%TNXqOZx#rw@-G*r+r@s!OcNY&cJXHPD9kqT2DPk)6$1wcIhB`z;|%&_hipvyIO5LxN#HqeJ#-8"
    b"o-RV-$(W?;{W5?4{VTnhnDMJW<u9Ipmw)%_Wg#^d<VGLTLOqbCFbJHEHr<R*z*mObqvG9azc%j5{zxQPYf~H;L>&MLH)p2py7e;UA|Su)Ht|;P*`?wJ4E$5G"
    b"V(^&WF{|5dO&W@-Fjwe27^leMhu(+$A4@<r-KJvp9eV5~^)8qFYP(=paNKmu#trY24Qk37b}j+M!L2$DABeu!6(Y?Dooe^YHJu8N!!HUT<G@u}tTw^+n`Yy~"
    b"{9?0%`*leNIEb4)xmf8dW6^p@y6-bbSD6gVW3nBCpT+2X5`;!mJ;qzOE0yji(%eh=wd<8R*rMgVOT2fCtXJC3*MMZIfEn;F+aIa2BpNFb^cWOKL@NR$s?q91"
    b"=yGUlg-eGiz(uHo|0(elkCbOLAZ4>gJ+l(4l;ur02|)5eoZoSpkEsQXnko$%c1y|@?<PE>C&Q9667Z|ZF&qthEfs*nL~$Z8&3`AmI|#)HmfRCc$@d&Iargpt"
    b"1Nu0e#@M5pk3e0rU@C=x%(6wvg_-o-bkCl@rxx;_1S)URi*Dpa2z1CqoCGsuVa+xU{;~O;3aGHecVc4}M`+AJrL7!AVG7WWL-O2NmMNB{Q`x*^=##i7mH!>N"
    b"px(Rg3Y=dcws{7?(Ue|Ge*15MqqI~vPR7q~XKr;+ropytkiNPV?o@#^>P67-#+IC@R#m$7ewg}92l%(=UUmF%I)$;A({B|IpRd;Cf4<|fv(jTC!9JH*rCG{T"
    b"SMFr#uU5uX703V)PeuVB5^9Y%b3JMXbq<{PZ9;6_6Aw#{%l6(#yX0Qlj32kg4UX}wq^livOCha~P_A?7*gR%AOnE-3yiq4WUyEqDv@}W}boX4xJ%JBXwKZ4*"
    b"v_h<H<&a1_qfpws=BPRLm{EC)3aLDLVr*9#!IuN^w40fO8+p??7RN5_25=!1L32@y?&J{tt=Pcl5(Y^jPRl~|;j~E)N^f|n*FnA^rwIo*)_|H=1D8$cn-b`N"
    b"l~>uL4aiIwQQa_;v73qj)WqWBM#2PZYfZ=LrPa)e*tS^NI8Cco>L~|o^z37U@M9Jz&T@(9>3a347E<idr9>2yxhA2rWbxYV*d_n9vZk}vp=H@gB0~C4wh8Gf"
    b"L=7#uTp|J(<A?49Tv4lZC2VdmeZ7IQj3htB$>!}N+%3etE7%?yctUkI9>`Rusb!4idtPZ}?A^!*W0R|2-;qc~NY>>Aw;LCG&7whmi2d+J3rgT#8eLShx}Q*%"
    b"-MR2tbD#oIoKiXMy^rOoS+JOyRf7&ko2UO)AMCn;0hOn|GHSL-s{-_!H&rM<QK|t&uzF|+TYKFsxv;OkHM@9<Ms6A=DpVL*v#w5p?cAAHtCm>xsL7Qo%{Z_&"
    b"Wl7P9+EI!f`7OIP{S!k`Gd>!(?XOzG%OGJ(i1U%_S7wBqLISN9UWe_6JcV+)Ks@R%%JfCZg$s|ObfDG%RJ_nw{UJ-B+I}e#V<b6r7u&uEx4yOkKnc7ZY+aCi"
    b"u-05n(67C_BustIT(9^hrhr2Z6I<x?W?(od%|cu9T`0Innl5MO{dagGGH){(#DO8P;m=QY35!(F`fZC&Nc>A{#@H;b48_hSQ3M=}`B74^6$KcLsU!y|iE6^t"
    b"5;dP{J5xO-#$@TnCe&*Ntok7Sb{J42w_RJ#M(JJkDcNtnRf3Z(ak$hpJajGoax89JxAD+k{6#9B3IK>lp#<J)JSMu)>AZ%;IJBEJAB)b)+(~?cy^Mb%IVo|`"
    b"mTVy^eTtZeY43ok3XPzwkX%3nf(cX;Q0q~`tv82PXg9Oet|;)LYB|u@_BWWL+kHt)Z9x>RIJa{Dz^00z*auV*1I&b)fr3`*N34Ro|3bLZuemGYt+B~r2;d-X"
    b"{_n)j6ilH<G1ML`y$38CgE5K6d&1+eg~9RaAE5lU4d!JUjJV(h^2;e&I_t{2)u1VN2+3eE4;6x^g|#b<0C+neSL>3_-yVWE*nT5o5aNU>%*;{Q3zeKoUMCWQ"
    b"Gx+ShtHx$D#f*zeP|B9@Zt;h83KG!Tt{YvmflH8baI9}We<_j@mQzvlg~V%k0v{AdkG}|<w3ald(6bFdCkDFLd2|4rTcV8nj?(%*cD2+nF1E)_!lL5$g(16m"
    b"GzpEH#v_kEOgt=MXVE<hhl^wCv@SSj+5t)r#9GRR_=okp`a(1(tWol$!ZLBtynmv@-nEU8#PdhkdQP`ml1Ylm4hPhjwsV6lpg2kY82NtkzJ7}lsNO|wbdgCE"
    b"{#b*`9F`b<b=~mOgjl{qRe`pFrFV9FYC`;o&WvJsDD_N@7C|7zHh}-SQ6Z=U`P#0RSbJ)!<ipX3>&r_Wtd-h%O|pj;3^u*l>fnwF*~KqgRte=r{@lE`Zf!gu"
    b"(qwYgwwSrGV~BgT+NI6_sLgC6?574V%0Jw-rQ7%GiW~Dn_=YgR3;_eWJ$lPs*ctZ_LPaRTuB;syf3cX6D6*4&-&MU}un<HPG(~t#Do(VrP$SSyBuoD!_$OEz"
    b"DNjYz|8ux!9(Y8Zdnwt@Om1_@;gacVbFG04ljSZ=CeUJ$fD;Cfx9Nfg)P=LS3}QP$=H*HkR<2_IoL{|~!+MH6$*5@aON2}ljTPQz3?lQI+=zkU#DIGVhOnV!"
    b"nQ0F+Gy*AiwPmzu(y?Q!xtepJz(_ATPB(i#MQVTKk~KO%wJ{~^6uSU<DHwJ~>^aGBrpzllK;DnrkiQaJi{zkc?tX2|om!dFhi7^;P9rhtX<JQ4gWG;|0)Ov="
    b"nr%-iTQy!RnnNJ<voy#MCUuyCZ`TaR99YlR{tvasqnvxNoK>9kiKHg<vq0fu<BhHplCfvWMw_+Gmh^g5GH;EGFHt0qW7fh4YPk6n!fp`lupD~0ghQlvbTN)X"
    b"ctQagY16sSg@g>nJI_PxT~KX!0|%`FmzAW?c0=E>fw&STFR;>h*huPn5C}EOH!W+X5s0sN`{eOWj^(}9WaM0WyWqMcTEe-|r5cqJe`z@BL1fB@u?eKL?lHb5"
    b"f=3a;9`F3S31(-<tWYW%b;(*uTRn-G5rj<Q)Eq?J6H(_O>aab&`z3!&`lI_LF;obXDM@3QbVj5?ybiUy0gTBSjt+eqOo9N%sy;du&gKLeulU*#0$Xaj6Htp~"
    b"=c;Pld3*<7+q{mhUA5D89xLaghbUhw>}zA^Q1D8D?c98~4#e*hPcLk9`6Pq!;o|)2{P_GG4oqkV-48mY;Zuoy`o5<M=Adh^`>+$(<0_j`r`my+pY*9VWgKbJ"
    b"d|M7JT<l^9x>IP$d34cE5`#es)ogXoY#jh<K>EWLe~_GIyHtavet|GkO_|7V@{~}BAttVd1J!BUr}7B{IBV|TLQ@HGjf3T8bQtG;A#4qORa7MD=jyWk72p*s"
    b"tkT+nJ)u32cLi=zr9a@5p4E9tp=xMpnc5wSA-ypa24h&cyj-u4?zcZFo0qGPkmu<Q3n5vb5nJje^wO%nqFp~6&win%Q=w*|_&(xSYtVJ2*@qySD{i0;Zf@!7"
    b"%z{gqAyOM_@rx|1z43C!grpQ*VbVc{Jjm~xgtM4P$9iUEX|}_`A}lMG7PWA!Srs0ldzs_RHN*9#T{?&d#tNCSQJN~S4>=tDB7gq!yZqZfy;AEj)Nme3O(i2W"
    b"gh+CPEKn8?TnBTkRNQ$EK{8N?O1s2D<}zF_$+XHZxuqRygN$+6eR9vwF)ft#%ggl3O}s{COQZH}9C@du*0{PLx}DO7K9><_6x<UFQX0llXXSRB*2{9EVd6Nq"
    b"hnN~Sty0`g5(Db3u2-aEm2j%=qd9M!ce44T@K|nEs)c@~O%8Y4%gq5y!DOTAT<Lw1B38HdEsDNq8<Gyi(txvV7p-eAG}9B+lgd>e&xo|cs@mB^YKS$+H{Z~R"
    b"zxhVtnEEkW1cD>C)L?LC=QWHKVcKN;R(!k>Xh=RY`6H>3pBfE^5Y>tDFN?KKrqUeU>e?|h?iMxvp%fLw$E4b7^QF#O{V-lUxD0~FeN+|b(s4O>yzF_ZVhq$!"
    b"@r{Y5ODGLQLP4(SscEGlWTO8Eh<wmo#yG30WMw<$v6QrOZu<#=WFBK2L1L2ntIW|wiYX{L=9?sYV@u2VS=8j(&CWsEZ}ydW`*7HVc;~YQ7c(H;W=H|pI@<Ab"
    b"`y(Y%r$Wc+D<?H}s1)>CHnB99D9&}k=yQ`y8>hn7Af8(A;e7RN{_Vl5ED`P%J!AD3mY0K0)kd2LTU3t-R?v2QBzL%-Sqj4#kHvLM^iB}K^QyV$WOm{ggq-GT"
    b"^5!Yj9<1n2t9J<_gq_QjZ&#IHr(Q)O68v4#6H&f)c-@%hOuq|2o;uKaz8!izx%b^>McX?_MhV?zIY%8Y2VRsdmiqF)8KXUy)SF%n#QNJ6t3hOxuE;r>nT^Zt"
    b"iC#25B|jJ@#@xx!FoWG(iB^;j3`tT&Yw?|%(mIPutpz{p>wZf<BRAgeF`k9FyV=gC0XpX)n*=%Hg~9m57K@LPT8S4V%M<@9qK;aS-bacs*@WvR#_6;=E~TR$"
    b"?RG=6#-@4-mfkEBWf+Q?Cxf6xWMJgbsn>9zvQ&-d#Ose{@4eG?nwe*@AEm<dD=-S^uvhf=%?wzSVeA_H_s;I_-WQ#x(YK$;NF+315k<+#57<*v3d9+V){UTX"
    b"{V*hr<^>h`n7#kHf%c0z?(A|TueLbn0uNGgyPF;3Khfx%Ly0Ti(i|ij^p+BR;A9{Y&XfueO%K5UZ7Ss)jXi1CjmZq;34^)d1s&dhH+C`WQ%p>cQr#zYcj0Ik"
    b"(dh^k7@hvmvXH2W)byvtRI7sHu&P$fVU=*jxG&3=nv>LOLHb+@H7iZ(XZ6*;)*24^X`TugX;vIRyBUP;kaG>zod*KNrI$<sPysxF!X($Ir%31zuwvSDuvWg#"
    b"4xR_Xa$g0;yjbK(O>HjNK#Qe0Nxe1KYU$0kZ%XQT5T;3i859XSB-N>Q@6r7S6#UxN6qhrmXwbf0IT%x;%2_C|lxDC-Ei}<HGuhRIBughN9WwS;a+ahg+Y=eZ"
    b"zj9?9iLsrd%d2M!IV539{{@jrh9;u!);%+qj9xkKbN8<B0|btQdqF}OURI>9<;0>u#IGB1?3pM}Fn?NpPLK8~HyUNz-D=Q{6XsGh8d7Wtx>~S7KqDp7a}i7M"
    b"1<5QNZ9Jht)mx>F(m6E@f$rhZdnTrr-Vw^jHOoFc(PPLqCg0+g_CR^Ly<4Y1x)Osda`1IGLtgXAph%imWj4y$Q&TRu2Rb+MtHdu{DW`r<>M~c2GHvfAtv6Y4"
    b"Lw9`;+j$=p-b8Y%TTSFd4_cKQD~mid-hmkXZbcl%TF^lG9BbaR{E_EvD*T^y#`qGYsWP6+#UZPD3UdM7nK-}Va#cECNX9FB1l_R+$(a&-7;`D>en0n&fpuwV"
    b"ow2|U&hGdS5m{FOE#S9RD$U@-ipgSZ6a#3EyEhl+p0Y7rHIRT>nfirLW%^>F?Ye#^SUF+WeNVm%aaeJcnHBeGb2daJrBbc67(ZmKI|$m$_H@;c_N~@j>K7`="
    b"zV`Y9YXaigzQkFLmTlZ?GGxP;!W;{s$u}jJl|V<`6ryaD3n6i1r~ast>j^=D!)OzlRtV0ZlQ68A5URA$xAuay(OZ<R-~GP}gks?l1`S&(Ae9j;M7m_`p{cwU"
    b"pwt}9TQ?rvkguc$s)l7u;VFCFetaE2vY3e&mD(Y05b#QSkaG(vrhSzRG45y8$J!Fwzk)<y`^lKSXz>dKxefz7!M<TN;)ZY(8z;2^84Y!RxH7i>g{?o<C-fB;"
    b"Pp=OT1R%O|Fgy?qzG7NM`E>&I*OldurpBW$?S!0s?Ga|uXq5Y;KS=2Gqw=ClWV3W__XL{1Ck|eqK8cHI^fP2KJ*=QAe;N2!`kLMf`-Gv*TBvB@*l2hhB~6|p"
    b"G+ilS<2R&z=lnYTTLPq%s7yym`1ENyccS<tgk5i9Kr9bBR_Yt?-uKNa2K4U$=-_sIuJ)k2yn$3ZkLCEiH_!?|?u=|5vWmIvVE&m4=!AM=L@+Obb&oJHFg-O2"
    b"ySLs3F^FqnqygMCwt0GN{trr!-~jpYy%AY9%nS|PpMUz@XHFd*x)7k<lY1mVgQWD2^bPQh3+Mo)!s1IVj3i!q$e}8Te=af3?bu21TKZckbwbGWGxP3aqoJ43"
    b"Khi9rd!fA&1f5;wJ~b>CSpa8@IYoz+=i+C0sz+^Sj^vT=W1vSwsF^WUxTi;z^c;#N$tuAeaYo$26eT{hP<EnYG1TOjToO3FsX~JJGp8K~+4jT`rJYpY#Ef>@"
    b"Nm2oF|2H-H1f5tdYHyY$I<JSmhJ9$jFf1}l+|zCc7;%+UBdK&$+dyLzf^uW)XkH7Ff|M)(a{Z(7cO`*!hyb@|Xe7`oHJHjetA}Ga7I#|8ITv__P%UWfPCdOY"
    b"NHGCb)WGDmONMUdDe*oSYHBPdJ#hd}FJXh5iS<^;XbVC2cCEx00wAF!>b_)cdFg2Q85>*?{{wqVR-&(kZI(7;=koOZGk+}^Gxf4U<grw2-TRZH%a0c)?@!Kz"
    b"FYfZ>?DG6VEUfT0bN&@`Td-}zq$E>jxRi1ewduJ}%_`eD{_yb`8B`6qEsS*4LtT}hI7u^2&Ip|V1)F<h73LWCZ_OCJ#X0ACQE8tvUN1Gdc&V+$O&sYi(zeJq"
    b"nTBAjH<R*Dh5T611xygkesQQS<+1%Dpgyi&QG?9WM=tiv%u`o~&Bj1&ry&ZhE>e)^f{md=L3Bxgq=ZsSJE*O5{_pI$u$?gKLgj2cM2%W5nzg0DJ+!mEI-(AZ"
    b"yFiMt2VN&rA=Aa<LSt6cb0PCeHsL5I8OM~8$K0%~NIeLoW|Is8i%EygN|Df>71hA{lvFYcW1)!gugbL=4*tvI5(@=emKI7)#gN9;#5#|?&pl&~h1lyP@2wFu"
    b"PrvI+*%aMY^A-cr-n2+NrQ<4M8^dC3$uYmf`OXp$&8;=gp^_64vdg0IWYvZ|n2GImm|Bj6pok>|kDqb+w=L<0(qmzkav02Ee|Qw>#w^+DLtTDHi^#M1IrUax"
    b"cziWO&A89|P)Pu4@K_0oTfp-7XrVJNmuRQw%uqq(#8`m^_7!EVASK#R<&a+q?r}7MgV83yo-U?5@%0k*@@z2Vp$y#;(o@LqQY%Ayyv1JPDGsqoB*CGppQ`;`"
    b"DDl-2>@eabadp&mya+sxoAzKYiR|0Tcy8;?qjq8{+R?uW0`;F*i@*DIHW-gn@z<0WsUMi|cdJM77GvyREHZo>5kp$7fxHLDP<?A1mbqX9_nQs|Y4>AMEy7C2"
    b"C4w_X`{MguDw*agC*Zg_zRq26*=y8S-p7_|*iycu9DVk;=8-N%Q9F`+ugRI!Bzy|mr;6oq^R^Vd38hMgvSr6Nvh;Xs39~~|3$XfLQ#w(0g+3OveB9$J_WOpB"
    b"@qc72ZZkwCgPefHfW*y3TvxOB8h;T(Wg$ui$a#48Hfpsu-R!j}v9%~aT}7Rlw61I0T%N7IcDv#@@iGC?Ed{yF)^v}+xnztB$?A|>ZJ{`@ga!D_duYBh<I8E;"
    b"D^`V3^uVRGPTGsz>}bP?U6g3;qKvql?H-$|S_iahLyFRZ<UP8nh={Oi2QB@twVy*2`y=D@>ijP!XGV;Aba{Dl^(A|B)qbj)g5w%6L&1?Yav1Qiaak9t`4OoP"
    b"4H4u`27{j9KUwKbv`&n{OBUpF-jj8sDP>5Gdtin--M&M6$o?*RnTcD#1(nh)v0wK~X(gE>Dl`q8(*q7avT77b?ZHBS_JKT`%UMt-q;hsfYpZ5k#gimy0ac`e"
    b"o;!HZ8~_O8=vuC}?f<OF-etD5&kQz`uIzKem@>>~s>k0L6U+^jauh){z^jcJ^u$Z3MrY({WY}}ESwpZx5}cu6SdHFzk|Ah~dRF67{|j*v&e6mu{GCxj&uk#T"
    b"!|iw9RL%`3FB~?JZwQhNmz8<^CtJu#(4At?*;56UdTfYAY`d~kexfI8B;#=_jISwfolGsR!Wg=lT)%iaF85`w)qBz)?n&U-!>d6QZ}!C6W<HaURRZqwckI*-"
    b"N+L)~rGQ9oNCp7Mto{Wevy|RF)<Knf(41Ue9sTg`^zx^ZH<LrbTNzEbM}R!UCEGG0_uE2jkmQcKtF&3i=Vw<J=kMMr!`;#G)yJc&^NTNup-O*e_2n#!P*o*m"
    b"V4f5+UKaU2c2~l9q<IFS$c0cE2qaNaOmN?&3Qa3t_wK4{CQSxRETIG&!TWk)*}c>(7)PVk#smPlIVg}LMq&#~>YIBk+U&QCAg!2=h56w%dL`%=+F(9AzONd2"
    b"+B00F$GG|dy^E9@I^5FDGbK_=qQq%SxFpM7sib+mLiN?5D8vafIr6^{6Si-*&jTtUmIs{7Gjk(X;r6?N0Is_bm~6^}NV};VG)hWpXGrD2X2#t12K-^3K)fCW"
    b"uges?kc|rsdxMz?U9hrxC}+1H*p?y|IGI16DG$C}{`5p{^d*}Z$UNB+MM?L+a8oaSx5GecH}s_#mOP;-8H0e}XOY?t1T#W=6X^RQ=Opt<PGkUEE(HP>dyHG|"
    b"+0mgj<+MSfg54t{kDac)5OTuJpv$)sD`jt1_eyg{iXKzk@}kv46?#n^{mAhHP2CnjaJcl6E>*S{1&CM%b%&Oc!e}1K-`HJ=(tySyi~Ku-VaJ6gp%9c9b~a;!"
    b"TWVyX*#!3(cQ}ojPkVA6_pJU{Oq@EAd|jb$FA7StgmpmkA0)KtEUh_vwN@BeAGXtBQR0wFd6yN2NNpF?rnNvzd}13+#J|I#9B(k(48?jXki&Bm7t$dhvHt{q"
    b"dJHQcbCBtO#76dJicb=L&p%gR!u`z=7uWDY(GAr5q>g#2%C+{#l>-D3lpj;iw%uT+o4q2KT{1L@h%7_8N0KMe&gjxtqu*$(fsOL!_6%F;wYdg2J80IBCTt83"
    b"n1o6HbYiBkq+eQ?TDza+5};Tl40^nsL-U6pe_PIBUOV}4HVh~RQk4)p2v^Suib<RTORwxk>iQ4LOIe1lo*dF5aijHAz*b)}m)K(8#EO~$=&6F{Ng0rOzZnU7"
    b"F1*_8IBaeDHrPAs;r7Bo@~Mx2SVag6cq2T#HB@x%zq)Ren9!S&iqw!sJpFEjz@?6HNCL-3qpi~`%A%W$L-Pu4%DG}MOnUHH$13*wSEFWw2j5Am%t%W>QXhMn"
    b"!-yqe(7?xa@s`K5KyC&|?qzu1%I3P+&}ND=VNzF)herl7?FA*yM1r$vu)}JhHL=eN44Q)2sT8De!r`c#j&j#PO37G|1q%%CVrSPJy<3v$7k??pD`|u0rhqSt"
    b"QLx~&2>+SGd=-wMx;gN)4);XLr<G>KdxfqrRbc$2Y)g)K#Cm!QXK&M#DnB#OUs-pI>t^W7Y3Xn37o|z?ZKZ=-n*WXEV(N8JVs5ih2ZAz@<Ylo_PnrxJy8&_)"
    b"&f@J;Y~Lb?2ofdt_nhsKwsU}RC}CzmNDqdW$6gGrGOvyM40v}|Q;${&&RXN>^c}O3mD<>^5s(MuOfY&!J$JkdTB<(7PI<k^kcVC2&DM@EA>;UKRchP~S)~>v"
    b"EvNL=4sqYKc(e=}(HQi9Kbyod8?$q^HuIXq-fY~i@jAgR3^Nr_gMx@okrC^=N%vGse1)ApG|N8YY~q|w8ZzL^dHW;+#jR`Y=9TQK0sFvK7(nj?tGn4dZ$93K"
    b"(j=}+Pvy>De{6ze9LFV1abm|Jm7!Rn>4NTmZRA^I&lH6mgu)NP5WR=Wx<r3zX`l4qL?m!%(85P<FA-_1`PG``y(4eXin=!|tb34J@NV(GvAq?~!a=q<TKdy3"
    b"pngpxDu35gp(k9sJ8Q7`zjrQA-o3qHNYLd^H>97hPLD5l7qe%QY1nXjw4tGQWeS-x?J3)v2-RA5Tl)nQn~LWX=J0|BJZO-SinoO3N>k0DREpi8!a8URQ5NZF"
    b"6=r|85lh|VfA3hslQ2!0Uec7cw0@a^@{%(sD(K<Jh8ap$4UTJVwci3c@v;v^JZtbl;|qPlQF445fH0YW_HG8IAabE<I1*MSSDQM($-1S7;{<^Li3(a<0RO8@"
    b"dwWPrlrlW<E&^lFH~Opms{x;yC5HC&P@JCqe13eyghe;PB2Me~)$6bRpy)>_$V}9Dkq>j!Soym7kMeVQi3mq_E_K#tDuuHhZs_{#FuNq_Mu+F8l1|6b{GR2)"
    b"!y?=N_EmAq@QKTxjtcsZXNTPDrqk+Gc4+D92~cY1&C!qaoUlSWr*HWC-1Dtq&B_|C?*SqjRD%kK>dsH^kB<5KT7Z^aah^+{>HH<3naQ*7WI!LU-WK2S*N-3y"
    b"NatNzX6=}N%?p0oq@RPqNb9S1jxLW+PoLpheDlpEfSj+t`6iI4F>j5^8d>PLx~``WC4**>d}AdvCPg_!@=2F2)o!-29W2xTm-|7}mQHpw)c;(wJ@ZbhDXyEH"
    b"%l~{w-=GEMb;!<21Ods0R6m|p@$C575K|7GM->yfm%3F3zeG{U=Ye2QK(XsbfR0jNY2DOp^Kk&cI-0V9mdFOKn@9ku+zeLT=Uim1=;=S-m2*Z+oZ6bZ;W(&K"
    b"5}~^n1JQe~?)G%VxSQ}~tpRCm9RJEmr2&ScW<-XG5-4wJK+da#%im!JmnOM(B+w%BB40f>?Dmb+shPch15VUu6BBU=IFwQb`CHYPjl^zGZppMHH_?z;xQynt"
    b"RDCnM;g#4D?R>pbQr{@2Xy4J=ksI63l)8w^30Jl9^RNNX8nLNz%Syb}k%bUuDA<F~be9lu3AH*;+Y1_{xjzhiv@(Zb)1uy6ST}7V1;xD~!^gT1kQg$$TIaMv"
    b")dTpNGzmej+uo>O!fvukd?K+o1=)X0bz{jMI{C66FkW>u(wdxQT%TASJ+orLcWGU*E3ITh^9#g&jGDy0j4OlI363{TiBmH5x;}_{4Oz<sZ%q2^7$54524=p="
    b"A<)p7&p)$XD1qx82h%Udjo{k-i~1Hx3%XK%HWBVS^N;1c){BMkPF#ofDkeu$Nv9j2@(ykHXKb!@s$zbbzxe)Te(?OICX=s`WW|9;Wz=4Jix9GPv6pelYnC0K"
    b"TwI;LJta+gazh#_^|peM2Hr~$5c}AZIJY6?N=s%&ix53YV<Bmj-ml~-AxXxWKR&_AJ}i)N9FktgAlKrdnlEGDSO=a+e{|(L1pj(!cqv9)+l}~;n=g?cdrU1*"
    b"yg-JvoOmYDL5f0fC1vcT_QT1Kr)Sye`}ZerPHFundFD-N(S1?xgP(YBx~Zi)LiH?weOx0052P+LehhQ%xT6)yqBWv@<Ne4-XKmO+$>FSC&V0MB=QDk(N50JK"
    b"0=M|_`TO^$SDJWI;(cR(Y}Z_K==76sKfZgnoBgovpR&i2_nY^Tt3suB_8oj#1(+_Sr&wb!WK$`JVxfC`HQ&}pNBn>nAyCjceq)!^J;di;5`V&2+gP=1;I`I&"
    b"HC;8V#qX7odZ{^lyAeaRtmo6-^G`TFaJsg&8*=v%K^@s&X+y$AY5L&ZY_c;{iyTf1(&^d6i?;pTl+%vaB_1?uAImtksl?bU9*55vs$_L@4Gzxf8zG9q#tSz~"
    b"5IxVoe-(QzyYL+~4I<Hbf8SLguNX2?%S?kn8t_~v&JZV%k0kbWs8HW%HpByUHd&R!h({tC!;zQpR5@o7@cdk<*Tk?8)6=q|r*9;}LmIeQIiGrnX!@}bGmZ6{"
    b"t;rroTeX&M&+4L-b_rI8G`vY1$XY}$`)0}SiGJ%QT1B3&KsOwd%u2q`u$!62V)%i~I5#xZHo8(;@wl)<2)U?0cHr;gWa?L3CSNy(zmH**fYd?2r~xhh$3}Kb"
    b"pRuRb&YpwwGSd{df<1H(g66@Yc#%S?6)Z?Spq@^n7!uq|wvN|TAxOrpA5(j&^RkqtX;DLJk)ebU$TO49-xU<6D7#Q@2@SN_phnxFIaW$!wYK!q+p3+tv=zW!"
    b"Q~?VTxGUD^sTqMqj8iWGJz;y}P66Hz+Zzffo^QzVDN`}igF^sXn?#4_`26hhBWb&vlm9w8zPfow4*0v9(Be=WhnwIG-V9yYKacV)QpMq-K0#;@Lrln2iSgPM"
    b"Q~$(?%N0u*?TiTJtosxZsZlMe=ZSU}=Rv`?=Jo_vHn!T-hONqCwHNunQl-nD?E+oCkz5)mbLnB|J!-rySnO?>tX~mXZw0FYR*-JbA}7;L@rb>0!e4{J*Nx=b"
    b"*&EqIv~-q^Q5)I`s>08rj3rBrZyyA&_qV|f8FV4Mvf5}}VRE3L<i60Fj5{c&!fx+!g;Pmyyen@z6;ygI#l^DQ?=1siJ59w4OjerGA6S8)BJP5RQ${N$j#7Hq"
    b"RZq9Ar}k~g?VVpCRx{ec?najE=J@FB_~ae^?dJUAhMY(;u8&U7CWq-6G8Ysl4l<JfiP+Pm>2Z3Rwoms@kI#QTxrm=j1|g+f8jn9iW|E7ZeInO&4>nT<n<=ms"
    b"H(~G14V5`Ei$e{sOQQ(gM%zl#oRQZy!0m7b#23>kyEAqpkKfU44KCT(OZ%dW7VrXO0nvHjd#M>U9b(_m@q6HG&RuXs8910H4>h21b7>P(8C#PZ>>`PW`6nfj"
    b"9!t(Z7_PPhD_thWV<DE5-+k<E3YM?#KAm&i_(SUf>e5ROo?Y#vc}NKGbyZp`ZTK<KEgG--1WPpV&EYYGHX?)mA;RP`I3+p|XM9TcGjfosSs*wjwy+}WX!0Ie"
    b"_AJT1m{m66NQ;~7GK(~dKWe6j_fOw&{vvC0iZ!~gw}tcA5X|~aku!VRM0wb(ExGFoI~B)>W~s;q&9xu;ZsQkw`e!Q^5wn<W411{rWF+}lRkPrl{13e*FkL9G"
    b"cN=-y9NyWiIh~yvutmTy0!7A-=oE}OZ`Vw6@(f#93Nd@0J**dHqwq|rm~a*BkT)?AxE+(DHn0d1auU5@DuE5&U}h=G6$}i3J?%*-bq}NsWH5^#wE{1)_)^H8"
    b"y^9kcmvO66Y)zlEkjwLFiXlq<#FF3a9psD#R-SK!tw_q)QS-~sI&Ah7I^KuQPU(+>;Lbdh2yAKTN>7w2a0DXs8{L(8&!0AgNbZGw=tn-VGj#OV315JwqfzXD"
    b"3}I0+s<emn5nk>3ZrJ+@B+XtIw;S0+aRzP-=|ZFFTgha0CS^H;JlL4m+4WbKNdkGBV?@z4+|_LNyDip;EE95q8j@ElE(G8Mz>zI1##$iZog(kM*Iz->a4M#n"
    b"4LXmoKQFP3((f8jvxgFZ!p2(=OT77%6yVB3-his}ZUb^_WnJoCGOQfY9G&2Q*4E1pW!qW0A=s?Df>=VRdK)|3<<a{S1!j3yY2RM%q-^pL&@PpI)-6#ddMEXI"
    b"CbH1LJqbh&5t*a|toFJQ?6@2i^}-;3#Vj<kqCiK0+d{*qTWT49i;r1>F!Er4`+}=#rqhw3sJkEX9`mOGq(LHlgS`A%Yb>}7QlH_9L^{mP4rWfL3S;=@hS%ce"
    b"hG_=S(dWAP>i_%y0ev@IZU"
)

SENTINEL_PATH = "tests/fixtures/asset-unrelated.txt"
SENTINEL_OWNER = "fixture-unrelated-data"
SENTINEL_BYTES = b"Unrelated fixture dependency; no verification authority.\n"
SENTINEL_KEY = (SENTINEL_PATH, SENTINEL_OWNER, "classifications", "DATA")


def _value_digest(value: object) -> str:
    return "sha256:" + _sha(_canonical(value))


@pytest.fixture(scope="session")
def portable_inputs(historical_source_review_ledger):
    """Load the pinned review and its history from the checkout ledger."""
    assert Path(carry.__file__).resolve() == ROOT / "src/verifier/runtime/package_source_profile_carry.py"
    proof = json.loads((FIXTURE / "provenance.json").read_bytes())
    assert proof["schema_version"] == "verifier-asset-source-review-fixture-provenance-1"
    assert proof["source_registry_sha256"] == REGISTRY
    raw = (FIXTURE / "before-owner.json").read_bytes()
    assert _sha(raw) == proof["fixture_sha256"]
    fixture = json.loads(raw)
    assert fixture["schema_version"] == "verifier-asset-source-review-bounded-fixture-1"
    assert fixture["owner"]["object_id"] == OWNER
    assert set(proof["current_sources"]) == {surface[5:] for surface in fixture["owner"]["surfaces"]}
    assert len(proof["current_sources"]) == 16
    decoder = zlib.decompressobj()
    data = decoder.decompress(base64.b85decode(_HISTORICAL_SOURCE_ARCHIVE), _HISTORICAL_SOURCE_BYTES + 1)
    assert decoder.eof and not decoder.unused_data and len(data) == _HISTORICAL_SOURCE_BYTES
    source_snapshot = json.loads(data)
    assert set(source_snapshot) == {'src/verifier/standard/PACKAGE_POLISH.md', 'src/verifier/standard/POLISH_INVOCATION_LEDGER.md'}
    sources = {}
    for relative, digest in proof["current_sources"].items():
        assert relative.startswith("src/verifier/") and ".." not in Path(relative).parts
        sources[relative] = (source_snapshot[relative].encode("utf-8") if relative in source_snapshot
                             else (ROOT / relative).read_bytes())
        assert _sha(sources[relative]) == digest, relative
    assert "sha256:" + _sha(sources[SOURCE]) == NEW
    reasons = historical_source_review_ledger
    assert _sha(reasons) == proof["sole_repository_reasons_sha256"] == LEDGER
    return fixture, sources, reasons


def _build_selected(root: Path, fixture: dict) -> bytes:
    """Small native selected package, with independently retained owner answers."""
    from verifier.core.namespace import NamespaceObject
    from verifier.runtime import namespace_contracts, package_manifest, tier_zero_manifest
    from verifier.runtime.tier_zero_profile import installed_tier_zero_profile

    owner = deepcopy(fixture["owner"])
    assert owner["object_id"] == OWNER and owner["operands"] == {}
    assert set(fixture["retained_path_identities"]) == {surface[5:] for surface in owner["surfaces"]}
    assert len(fixture["retained_path_identities"]) == 16
    profile = installed_tier_zero_profile()
    retained = {
        "schema_version": tier_zero_manifest.MANIFEST_SCHEMA,
        "profile_id": profile["profile_id"], "profile_digest": profile["profile_digest"],
        "repository": {"remote": "https://github.com/TimeLordRaps/verifier.git", "revision": "1" * 40, "source_root": "."},
        "objects": tier_zero_manifest.installed_object_declarations(),
        "obligation_denominator": tier_zero_manifest.installed_obligation_denominator(),
        "surface_rules": [{"category": category,
            "disposition": "EXCLUDED" if category == "unresolved_surface" else "OWNED",
            "owner_object_id": None if category == "unresolved_surface" else "verifier-core-self",
            "reason": "Synthetic source category."}
            for category in refresh.self_polish_estate.REQUIRED_CATEGORIES],
        "obligation_reason_provider": {"selection_status": "SELECTED", "path": "reasons.vstd",
            "sha256": "sha256:" + _sha((root / "reasons.vstd").read_bytes())},
        "node_reconciler": {"selection_status": "SELECTED", "path": "src/verifier/runtime/tier_zero_reconcile.mjs",
            "sha256": "sha256:" + _sha(Path(tier_zero_manifest.__file__).with_name("tier_zero_reconcile.mjs").read_bytes())},
        "claim_boundary": profile["claim_boundary"],
    }
    original = tier_zero_manifest._namespace_objects(retained["objects"])
    rows = [{**item.to_dict(), "specializations": [], "surfaces": [],
        "reason": "Synthetic retained role.", "classification": {}, "obligations": {}}
        for item in original]
    assert len(rows) == 26
    rows.append(owner)
    sentinel = {"object_id": SENTINEL_OWNER, "kind": "DATA", "specializations": [],
        "payload": {"representation_role": "Unrelated fixture dependency"}, "operands": {},
        "surfaces": ["file:" + SENTINEL_PATH], "reason": "Unrelated fixture dependency only.",
        "classification": {"DATA": {"status": "APPLIES", "reason": "Unrelated fixture dependency only.",
            "evidence": [{"path": SENTINEL_PATH, "sha256": "sha256:" + _sha(SENTINEL_BYTES)}]}},
        "obligations": {}}
    rows.append(sentinel)
    graph = next(row for row in rows if row["object_id"] == "vstd-package-graph")
    original_graph = next(item for item in original if item.object_id == "vstd-package-graph")
    graph["operands"]["members"].extend([OWNER, SENTINEL_OWNER])

    # The golden row is the expectation source. No candidate capture, review
    # builder, or successful-proof stub supplies these retained answers.
    path_bindings = {}
    for relative in fixture["retained_path_identities"]:
        classes = sorted(key for key, answer in owner["classification"].items()
            if answer["status"] != "UNRESOLVED" and any(ref["path"] == relative for ref in answer["evidence"]))
        obligations = sorted(key for key, answer in owner["obligations"].items()
            if any(ref["path"] == relative for ref in answer["evidence"])
            and (relative, OWNER, "obligations", key) not in DEMANDS)
        assert len(classes) == 12 and len(obligations) == 6
        path_bindings[relative] = [{"object_id": OWNER, "classifications": classes, "obligations": obligations}]
    path_bindings[SENTINEL_PATH] = []
    identities = {**fixture["retained_path_identities"], SENTINEL_PATH: ["byte-exact", "sha256:" + _sha(SENTINEL_BYTES)]}
    encoded = {_value_digest(bindings): _canonical(bindings).decode() for bindings in path_bindings.values()}
    ordered = sorted(encoded)
    body = {"schema_version": "verifier-source-semantic-review-profile-1",
        "reason": "Bounded retained asset associations plus unrelated pending sentinel; never fulfillment.",
        "binding_sets": [encoded[key] for key in ordered],
        "records": ["\t".join((relative, *identities[relative], str(ordered.index(_value_digest(bindings)))))
            for relative, bindings in sorted(path_bindings.items())]}
    graph["payload"]["source_semantic_profile"] = {**body, "digest": _value_digest(body)}
    current_graph = NamespaceObject.create(graph["object_id"], graph["kind"], graph["payload"], graph["operands"])
    document = {**retained, "schema_version": package_manifest.PACKAGE_REPRESENTATION_SCHEMA,
        "namespace": {"schema_version": namespace_manifest.SCHEMA,
            "registry_digest": namespace_contracts.registry_document(namespace_contracts.namespace_registry())["digest"],
            "extensions": [], "objects": rows},
        "representation_updates": [{"object_id": graph["object_id"],
            "retained_object_digest": original_graph.digest, "current_object_digest": current_graph.digest,
            "reason": "Synthetic bounded asset fixture graph.",
            "evidence": deepcopy(owner["classification"]["POLICY"]["evidence"])}]}
    # Selection is a real gate both before and after carry adoption. Its result
    # is not replaced just to make the generated fixture usable.
    assert package_manifest.select(document, repository=retained["repository"]["remote"],
        revision=retained["repository"]["revision"])[1]["status"] == "PASS"
    package_manifest.validate_bridge(document)
    before, _ = carry.adopt_document(_canonical(document) + b"\n")
    assert package_manifest.select(json.loads(before), repository=retained["repository"]["remote"],
        revision=retained["repository"]["revision"])[1]["status"] == "PASS"
    paths, recorded, pending = _profile(before)
    assert set(paths) == set(identities) and len(paths) == 17
    assert len(recorded) == 288 and pending == DEMANDS | {SENTINEL_KEY}
    assert len(before) <= 256 * 1024
    return before


@pytest.fixture
def subject(tmp_path: Path, portable_inputs):
    fixture, sources, reasons = portable_inputs
    root = tmp_path / "asset-subject"
    root.mkdir()
    try:
        for relative, raw in sources.items():
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        sentinel = root / SENTINEL_PATH
        sentinel.parent.mkdir(parents=True, exist_ok=True)
        sentinel.write_bytes(SENTINEL_BYTES)
        (root / "reasons.vstd").write_bytes(reasons)
        before = _build_selected(root, fixture)
        (root / "objects.vstd").write_bytes(before)
        yield root, before
    finally:
        # Remove only this case's named temporary artifacts, including the full
        # sole ledger. Setup and call failures retain native pytest outcomes.
        anchor = tmp_path.resolve(strict=True)
        assert not tmp_path.is_symlink()
        assert not (getattr(tmp_path.lstat(), 'st_file_attributes', 0) & 0x400)
        for name in ('asset-subject', 'journal', 'recovery-journal'):
            target = tmp_path/name
            if target.exists():
                metadata = target.lstat()
                assert not target.is_symlink() and not (getattr(metadata, 'st_file_attributes', 0) & 0x400)
                assert target.resolve(strict=True).parent == anchor
                shutil.rmtree(target)


def _fixture_inventory(root: Path) -> dict:
    # Actual fixture bytes, including the reason authority; no constant success.
    files = {path.relative_to(root).as_posix(): "sha256:" + _sha(path.read_bytes())
             for path in root.rglob("*") if path.is_file() and path.name != "objects.vstd"}
    return {"inventory": files, "census_digest": "sha256:" + _sha(_canonical(files)), "unavailable": None}


@pytest.fixture
def native_subject(subject, monkeypatch):
    root, before = subject
    monkeypatch.setattr(migration, "_capture_source_inventory", _fixture_inventory)
    return root, before


def _normalized(raw: bytes) -> dict:
    document = json.loads(raw)
    document["namespace"] = namespace_manifest.normalize_manifest(document["namespace"])
    return document


def _row(document: dict) -> dict:
    return next(row for row in document["namespace"]["objects"] if row["object_id"] == OWNER)


def _graph(document: dict) -> dict:
    return next(row for row in document["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")


def _profile(raw: bytes):
    profile = _graph(_normalized(raw))["payload"]["source_semantic_profile"]
    if profile["schema_version"] == "verifier-source-semantic-pending-profile-2":
        baseline = json.loads(zlib.decompress(base64.b85decode(profile["recorded_profile"])))
        pending = {tuple(key) for key in json.loads(zlib.decompress(base64.b85decode(profile["pending"])))}
    else:
        baseline, pending = profile, set()
    paths, recorded = {}, set()
    for record in baseline["records"]:
        path, kind, digest, index = record.split("\t")
        bindings = json.loads(baseline["binding_sets"][int(index)])
        paths[path] = (kind, digest, bindings)
        for binding in bindings:
            for scope in ("classifications", "obligations"):
                recorded.update((path, binding["object_id"], scope, key) for key in binding[scope])
    return paths, recorded, pending


def _assert_exact_scope(before: bytes, after: bytes) -> None:
    prior, current = _normalized(before), _normalized(after)
    before_paths, before_recorded, before_pending = _profile(before)
    after_paths, after_recorded, after_pending = _profile(after)
    assert len(before_paths) == len(after_paths) == 17
    assert len(before_recorded) == 288 and len(after_recorded) == 291
    assert before_pending == DEMANDS | {SENTINEL_KEY}
    assert after_pending == {SENTINEL_KEY}
    assert after_recorded == before_recorded | DEMANDS
    assert after_pending == before_pending - DEMANDS
    assert len(after_recorded) - len(before_recorded) == 3
    assert len(before_pending) - len(after_pending) == 3
    assert before_paths[SOURCE][0:2] == ("byte-exact", OLD)
    assert after_paths[SOURCE][0:2] == ("byte-exact", NEW)
    assert {path: value for path, value in before_paths.items() if path != SOURCE} == {
        path: value for path, value in after_paths.items() if path != SOURCE}
    old_row, new_row = _row(prior), _row(current)
    touched = []
    for field in ("classification", "obligations"):
        assert set(old_row[field]) == set(new_row[field])
        for key, old_answer in old_row[field].items():
            answer = new_row[field][key]
            old_refs = [ref for ref in old_answer["evidence"] if ref["path"] == SOURCE]
            if old_refs:
                assert len(old_refs) == 1 and old_refs[0]["sha256"] == OLD
                reference = next(ref for ref in answer["evidence"] if ref["path"] == SOURCE)
                assert reference["sha256"] == NEW
                reference["sha256"] = OLD  # undo exactly the reviewed byte binding
                touched.append((field, key))
            assert answer == old_answer
    assert len(touched) == 21
    assert {key for field, key in touched if field == "classification"} == CLASSIFICATIONS
    assert len([key for field, key in touched if field == "obligations" and key.startswith(("POLICY-", "PROTOCOL-"))]) == 6
    # Undo only the named graph profile and its representation digest. Everything
    # else, including all other owners and retained history, must remain equal.
    _graph(current)["payload"]["source_semantic_profile"] = deepcopy(_graph(prior)["payload"]["source_semantic_profile"])
    before_update = next(row for row in prior["representation_updates"] if row["object_id"] == "vstd-package-graph")
    after_update = next(row for row in current["representation_updates"] if row["object_id"] == "vstd-package-graph")
    after_update["current_object_digest"] = before_update["current_object_digest"]
    assert current == prior


def _mutate_answer(before: bytes, mutation: str) -> bytes:
    document = _normalized(before)
    row = _row(document)
    answer = row["obligations"]["ACTUATOR-0.1-command-to-effect"]
    if mutation == "partial_path":
        answer["evidence"][0]["sha256"] = NEW
    elif mutation == "missing_reference":
        answer["evidence"] = []
    elif mutation == "wrong_owner":
        row["reason"] += " Unreviewed owner role."
    elif mutation == "wrong_reason":
        answer["reason"] = "reasons.vstd:substituted; fulfillment NOT_ESTABLISHED."
    elif mutation == "fulfilled_declaration":
        answer["declaration"]["authority"] = "PASS"
    elif mutation == "changed_classification":
        row["classification"]["ACTUATOR"]["status"] = "APPLIES"
    elif mutation == "changed_recorded_declaration":
        row["obligations"]["POLICY-0.1-rules-and-precedence"]["declaration"]["scope"] += " widened"
    else:
        raise AssertionError(mutation)
    document["namespace"] = namespace_manifest.compact_manifest(document["namespace"])
    return _canonical(document) + b"\n"


def test_asset_review_exact_native_transition_preserves_whole_document(native_subject):
    root, before = native_subject
    captured = carry.capture_asset_source_review(root, before)
    assert captured["eligible"] is True
    after, result = carry.asset_source_review_document(before, captured)
    assert result["rebound_reference_count"] == 21
    assert result["promoted_association_count"] == 3
    assert result["fulfillment"] == "NOT_ESTABLISHED"
    _assert_exact_scope(before, after)
    carry.require_asset_source_review_transition(root, before, after, expected_review_digest=captured["review_digest"])
    assert (root / "objects.vstd").read_bytes() == before
    assert _sha((root / "reasons.vstd").read_bytes()) == LEDGER


@pytest.mark.parametrize("mutation", ["partial_path", "missing_reference", "wrong_owner", "wrong_reason",
                                    "fulfilled_declaration", "changed_classification", "changed_recorded_declaration"])
def test_asset_review_refuses_semantic_or_partial_reference_substitution(native_subject, mutation):
    root, before = native_subject
    changed = _mutate_answer(before, mutation)
    with pytest.raises((ValueError, KeyError)):
        carry.capture_asset_source_review(root, changed)
    assert (root / "objects.vstd").read_bytes() == before


@pytest.mark.parametrize("relative", [SOURCE, "src/verifier/schemas/verifier-quality-profile-1.schema.json"])
@pytest.mark.parametrize("mutation", ["changed", "missing"])
def test_asset_review_requires_changed_and_unchanged_owned_source_bytes(native_subject, relative, mutation):
    root, before = native_subject
    target = root / relative
    if mutation == "missing":
        target.unlink()
    else:
        target.write_bytes(target.read_bytes() + b"\n ")
    with pytest.raises((OSError, ValueError)):
        carry.capture_asset_source_review(root, before)
    assert (root / "objects.vstd").read_bytes() == before


def _install_fixture_transport(root: Path) -> None:
    revision = json.loads((root / "objects.vstd").read_bytes())["repository"]["revision"]
    refresh._require_installed_source_match = lambda selected: None
    refresh._source_coordinate = lambda selected: (_fixture_inventory(selected)["census_digest"], {})
    refresh.self_polish_estate._git_coordinate = lambda selected: {
        "repository": "https://github.com/TimeLordRaps/verifier.git", "revision": revision}
    # The manifest binds the content coordinate; a child process has no conftest to follow the commit one.
    refresh.tier_zero_manifest.source_content_coordinate = refresh.self_polish_estate._git_coordinate
    migration._capture_source_inventory = _fixture_inventory


@pytest.fixture
def publisher_subject(subject, monkeypatch):
    root, before = subject
    # monkeypatch owns restoration of every fixture-only global substitution.
    monkeypatch.setattr(refresh, "_require_installed_source_match", lambda selected: None)
    monkeypatch.setattr(refresh, "_source_coordinate", lambda selected: (_fixture_inventory(selected)["census_digest"], {}))
    revision = json.loads(before)["repository"]["revision"]
    monkeypatch.setattr(refresh.self_polish_estate, "_git_coordinate", lambda selected: {
        "repository": "https://github.com/TimeLordRaps/verifier.git", "revision": revision})
    monkeypatch.setattr(migration, "_capture_source_inventory", _fixture_inventory)
    return root, before


def test_asset_review_actual_publish_repeat_keeps_unknown(publisher_subject, tmp_path):
    root, before = publisher_subject
    journal = tmp_path / "journal"
    check = refresh.review_package_polish_asset_source(root, mode="check", journal_root=journal)
    assert check["manifest_write_status"] == "NOT_WRITTEN"
    assert (root / "objects.vstd").read_bytes() == before
    first = refresh.review_package_polish_asset_source(root, mode="auto", journal_root=journal)
    after = (root / "objects.vstd").read_bytes()
    _assert_exact_scope(before, after)
    assert first["manifest_write_status"] == "WRITTEN"
    repeat = refresh.review_package_polish_asset_source(root, mode="auto", journal_root=journal)
    assert repeat["manifest_write_status"] == "NOT_WRITTEN"
    assert (root / "objects.vstd").read_bytes() == after
    for result in (check, first, repeat):
        assert result["status"] == "UNKNOWN"
        assert result["source_freshness"] == result["fulfillment"] == "NOT_ESTABLISHED"
        assert result["refresh_is_admission"] is result["refresh_is_polish"] is False
    assert len(list(journal.rglob("committed.json"))) == 1
    assert not list(journal.rglob("active.lock"))
    backups = list(journal.rglob("*.vstd"))
    assert len(backups) == 1 and backups[0].read_bytes() == before


@pytest.mark.parametrize("changed", ["source", "ledger", "target"])
def test_asset_review_publish_recaptures_after_plan(publisher_subject, tmp_path, changed):
    root, before = publisher_subject
    plan = refresh._inspect_pending_profile_operation(root, operation="REVIEW_PACKAGE_POLISH_ASSET_SOURCE")
    if changed == "source":
        target = root / SOURCE
        target.write_bytes(target.read_bytes() + b"\nUnreviewed.\n")
    elif changed == "ledger":
        target = root / "reasons.vstd"
        target.write_bytes(target.read_bytes() + b"\n# changed reason authority\n")
    else:
        (root / "objects.vstd").write_bytes(_mutate_answer(before, "wrong_reason"))
    held = (root / "objects.vstd").read_bytes()
    with pytest.raises((refresh.ManifestRefreshError, ValueError)):
        refresh.publish_manifest_refresh(plan, journal_root=tmp_path / "journal")
    assert (root / "objects.vstd").read_bytes() == held


@pytest.mark.parametrize("boundary,changed", [("prepared", None), ("after", None), ("after", "source"), ("after", "ledger")])
def test_asset_review_fresh_process_recovery_preserves_scope(subject, tmp_path, boundary, changed):
    root, before = subject
    journal = tmp_path / "recovery-journal"
    child = "\n".join([
        "from pathlib import Path\nimport hashlib,json,os,sys\nsys.path.insert(0,sys.argv[1])",
        "from verifier.runtime import package_manifest_refresh as refresh\nfrom verifier.runtime import package_manifest_migration as migration",
        inspect.getsource(_sha), inspect.getsource(_canonical), inspect.getsource(_fixture_inventory),
        inspect.getsource(_install_fixture_transport),
        "root,journal=map(Path,sys.argv[2:4]); mode=sys.argv[4]; _install_fixture_transport(root)",
        "if mode == 'interrupt-prepared':\n original=refresh._exclusive_or_equal\n def interrupt(path,raw):\n  original(path,raw)\n  if path.name=='prepared.json':os._exit(23)\n refresh._exclusive_or_equal=interrupt",
        "if mode == 'interrupt-after':\n original=refresh.os.replace\n def interrupt(source,target):\n  original(source,target)\n  if Path(target)==root/'objects.vstd':os._exit(23)\n refresh.os.replace=interrupt",
        "try:\n result=refresh.review_package_polish_asset_source(root,mode='auto',journal_root=journal)\nexcept (refresh.ManifestRefreshError,ValueError,OSError) as error:\n import traceback;traceback.print_exc();sys.exit(24)",
        "print(json.dumps(result))",
    ])
    source_root = str(Path(carry.__file__).resolve().parents[2])
    argv = [sys.executable, "-I", "-B", "-c", child, source_root, str(root), str(journal)]
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    first = subprocess.run([*argv, "interrupt-" + boundary], capture_output=True, text=True, timeout=120, creationflags=flags)
    assert first.returncode == 23, first.stdout + first.stderr
    assert len(list(journal.rglob("prepared.json"))) == 1
    held = (root / "objects.vstd").read_bytes()
    if changed:
        target = root / (SOURCE if changed == "source" else "reasons.vstd")
        target.write_bytes(target.read_bytes() + b"\n# unreviewed after interruption\n")
    recovered = subprocess.run([*argv, "recover"], capture_output=True, text=True, timeout=120, creationflags=flags)
    if changed:
        assert recovered.returncode == 24, recovered.stdout + recovered.stderr
        assert (root / "objects.vstd").read_bytes() == held
        assert list(journal.rglob("active.lock"))
    else:
        assert recovered.returncode == 0, recovered.stdout + recovered.stderr
        result = json.loads(recovered.stdout)
        assert result["status"] == "UNKNOWN" and result["fulfillment"] == "NOT_ESTABLISHED"
        assert result["manifest_write_status"] in {"WRITTEN", "RECOVERED_PRIOR_WRITE"}
        _assert_exact_scope(before, (root / "objects.vstd").read_bytes())
        assert not list(journal.rglob("active.lock"))
        assert len(list(journal.rglob("committed.json"))) == 1
