"""Source-bound installed Tier-8 specimens for native replay.

This generated module only decodes reviewed inputs. It does not register them
or claim Tier-8 conformance by itself.
"""
from __future__ import annotations

import base64
import binascii
import json
import zlib
from typing import Any

from verifier.runtime import core_obligation_union


CASE_REGISTRY_SCHEMA = "verifier-self-polish-native-tier8-case-registry-1"
CASE_REGISTRY_ENTRY_COUNT = 26
CASE_REGISTRY_DIGEST = "sha256:7f44be28d5ed2daa53d2b3dc7b2c31b430f1e0699c7d9f01e0530f0b616a7d69"
MAX_ENCODED_PAYLOAD_BYTES = 32768
MAX_COMPRESSED_PAYLOAD_BYTES = 32768
MAX_DECOMPRESSED_PAYLOAD_BYTES = 262144
_PAYLOAD_B85 = (
    b'c-rl~>5|(<wl(@L`rX};BL+o$KUfCICa*Kmq(DNzjT;Ui0ThWr^08!-#EJ9ncWsm;y9djk6xLCx0uHN+MS>V|57='
    b'vA5C8pa@m&({pHDyk8vKnvd;Z_g%Ae1DRsZxuQ58SFt$%v<{MlW6u+cL5VR_s{OZ(mOhr29UzIgVRXYN$H?)>Whh'
    b'oN?-;??=hfUSS2e>ykk`lr8DuZQCN>doKW>sN1oD%{&Qe|ufFwR`)+{cCLVs(9t<zx`BC`}oaUKe+m*x7dLz-qtu'
    b'o{mZ$k>Fu(3Q+o>guW#EfPwkIR^uLs^%sKAg`kUcxUmwFC^Y1p^=2iYnwLZKx-)-J(UfrGQ^!iJd?#}V6H|H$1tV'
    b'qM3H|^_l(yi?NXm`7VUA<(hWpd~boAYJbrj*;JpzoZwr%djDac6d+&+_%LEneCmOQGL?{_DBC-{$4%QoP*uj)$iT'
    b'=VRK<<@@ipKRRi7p6;9MCBD}#mHF;+E{E0I{H49%nEgx9cXVD(9N%D{EKhfDfBQM@+pWVlMQZg+vHvj_$FZ8O*S^'
    b'k@4Y%!&y-m7HmULH>7@fCOZ*lB6J%~8XTPrqKGj3QW4%)Q&V55byX?`~CL1g1*%m*VfVQz6^+dR3y*whGo{&3vk*'
    b'kVn(-#PBdMA&z-yBUG+jH@;qw?mffE@r$}ak3cgxEoD^a~SO@OZt;d_pM157uzni5ldy0(~u`SY<Hk@znCbyPRAA'
    b'Yb)NFmOPTlX6|K9XH5d8I?T`7;_wLNw>gD#9r<#4AhUWt3S$)S}m9+h!Pvv0y@6&ysiGC!xf1fPRkcBAazNfX`9q'
    b')FBE=>0?wjtghGjZz6bk$VD@%A9oNuRK<ekju8?fcYn_iEdhuOJ(-{V$T!_i6PDZ4X)fjJ17>a}hao&XEqjARV+='
    b'GkvQ5e!S%`u)hK8&}JGsd9%ZDFr&NJWHTDbh$LW#ZD+;<v*Uu<bSL7q9n5;C@l%-OZm`0rI9*<|@o<SFr?WO=*ay'
    b'q7?s>9=1TtyX8Dz1<d&f3TGM=?dW+KBU9Y~KSGj=Rq@2>HBsURnY&v_nIU6#08Htcwu9EWUNsLd<(2KM$-{<43s@'
    b'6+17TgOZGvVT*G74-H;*x;(I*6-G=(|5_?m>ia?Xnzdv_DjA!l08n_gtzy){$OjHhjki$mDBsrf3-LDZkwZW>;49'
    b'tcxOkO8`%-I8LRXN{ai78?;1x7Yzz6P$I-2^E+2e@?Mv*lS|7Xb)8BkP$?5Kwa^1J^BVCbJy_3`Rj>UR;vq|RV3G'
    b'8MKeNC2QoMtjlu*Ojj8|$%F)fswwvuoSO$wuVu4zj@-wy=-EKo*esU|Z96(6NIu(Gfau93GCl#dU|beD$A?n<a}I'
    b'j>!zZVOw`48_kDFo+^&I3(4M$OW3d*vvjGm<k)57a<U=V@+poEDjyD{Bb?6NL<{jwFWX{$e48CZvZwLAUnE^F()`'
    b'E#<>qZBVF$zUXV}y)+3;hZ$=%yrOxypQr5fwTf9wAyo2`bBO?uv~c8AsWAII)+ZeILZwv2Nbj&DkN_g)8a-qp|9%'
    b'RP6)f%Z38vJLnYgSCp+$5Rd;2)T{6z3a1de~ObOWU?Ef`_c{>{_Rh8ec;)!RC&}1Gi-aZ3o~RYPar3(WuElsIN6D'
    b'5ZE+s3pGziI1AHfJ%)myEE#$(pG`ql$UbA+`U}tCeI=m0t9{V0T0>8L`e2lcw;gZAWynOMiZ+)<#w?CG{B>%e|-~'
    b'Z!qCY^t`7OVfD!!Ip=Cl^`^_?+Vna_QV{<JFS=+x?I1sa&tH#t*ifrB_bp@h8eh6!5px>v!_0)+<)MG}G}5anv8~'
    b'b8=5UaeTP1t#r8#Pjr3oHz(XXf63uTOww`eqp$yd_aoM6d}rS`(=NWMy+X%-qI>y2#{>HjGAv*IS!?;yvPrLRu&Y'
    b'<>&$3tCyK?AH2>oO4?y>zV+`Ay7?Q~DflMUGp?iJf}4jVENY-e1;=VT1`9fkYR*(Uip8&>rDlt%{%{ccTkcZyT2U'
    b'%JHo!(Fo0;y!l5nl6P+cDPS1F4>5CT#N5T2C>Mg$Gu13cq4q5%2V8{qUAMj4~R=_pOb8&g|-6m365*U5wXgu!+j0'
    b'+O*5LcIX5ra|3Q%Ws=hDYo`0!-6SJ=4<8p5o6s>OTaq;~o`r*Z9Z5PR5zr;6weBGbjjl$ikcIP+e*ROu)>f4)V&;'
    b'Q^5euhx>^-n*XE9_-@`B#Q7;M0e<etG@2p5FQK=Mwv%ui@RG2!dKxm9JRX@K86E7F8)K>B>S^zHo)-v#@M<6)G-x'
    b'*+^dn0pq1&jn`=R?0^399}dj_?ZEus4$Nif`>ZYkzv8}bv{y*2JkLqx{MtEJ231gmI8a?nzYw}=Jl5zkXk1vzP(A'
    b'yf|L-r)hT{6$u=|Jd_O`}aC>|=w)Whd*-WG3ve)B_dU;pr?Mo3>_1Htgw`_TV~>U>|nd5d#;bHZ`F=TdNoGvi$NU'
    b'fAHWMa@E0h$ira2)vpHzQ;saDW;fEuJjrvHLvTc4y(p@-m~BC{9y^+LksuwPe0YK-v0FgQ2gyxG1PB<EL{E9-#`m'
    b'mst+GLeE&_|WAnQD>xcJ0sKUQ&@J>Je^6bBUe*M$WfHmST&wc_HAx*);{N>pj;Fh8I0Y`gy>%+PI^`Fn}H)r&2r;'
    b'`ldt>z@d|Nd3R4{!ggjO$8;B5<AvD(-~y>Y@&rltIXJ7;2A;P=~^og?657Lg`7*apiGUxWJcC3n<sKUyA-*{m}gM'
    b'8rQ-Zd;iAIuil>fXU`>L|3eq}Uq4S0oK*4Qvh2bvU;JYMGg?GulMv{8{racs{EFb&^Jl*zM}lfa|8qg#`{C_*s7X'
    b'E8Zvfm+b@QuksFK&p3oB8>78>7cO2%0U&8Vafys%(S^02OSptM)}jOoTN{W_EtE5c9~_5Y=8-vQ2l-r&v8)4RWZ3'
    b'<z7jzm{JW;$PLd)*%kgVQ-CJdxC{EwA%S4mr&k16kelPpc~u@JSSx1Jm*9xT^%sUMK_bG{q*|B*Kf|#68-D$xesH'
    b'jMB#;42+8U|*4(k6C}bdmpsZ>iZlY2(Q?h}daSaPZ=t69%cu@(m7JzAp=HK>QFu}PJ(s@3|IW>i1*dsK^SCV@Uic'
    b'^GeQVwe2aV&12gQix}*SJ=C>)GdN`#WuVP<MPAn&$p5_V5~te?Mu_o4-z)`}3>r)$7Zv-}v^$-HWA7KF|@g(PE8v'
    b'o=-n#9%JS)K9k2ltbcz6k~~{rDU%@f7&Bnw`!SF1DfVGN;D|kzIJcdQr}%!s^L7i2g?I?~GfTF>>Pz6y6Jq_1K<s'
    b'jPx;(~48(?-Tc8C%0c^qx7*|1}_y~kQo42ORMaYDz=B7V+?{A^QTs&#&{EiiYx9Wr4%$Oy4velo;<P~3@l(+t2!0'
    b'$3`!>kyMO`o1BKBm!<r@!1Fr)@EwrnOcf14Pr>_cf5zZfRjabi`OK(190$NJM$QifX6_LZxSaVW8j751sFltHL!-'
    b'*DI4`C8_|BD2kRxXgqLAw(3e}5+zVh0-~nKe_U>eodqwtb;TIl!<5T1@Hn)6@br}~|oEPln9=@(0@^qsu@L3+YYn'
    b'J4li8=;b(Xb1iCrfFFw}8w{WNwi2#Uxv-=N`T>hfm$M@LM`g$X^1>MIGe70p42htcA{|X5#)J&r^(j!*5@J+pad<'
    b'0Jp8Wcnv>FesUmu*aPcjIH&Gn&mZS8_Usrx*v!mh%sj@-W6V6p%wx<v#$)3#J|M?W<1xa*_hneguwYFS`p)-iR+X'
    b'|2m1DKkvaYyn7(Qi9UBG-oCw(DURk_fwHEX^Ik3rY+)p!gq3>vSh10T|?Swox#7RYJ%6d|SWU_4D(F)6BotGe=?3'
    b'bklpS~3V^Bi!%v7|sv4@0VC`&O+Z)Wgx3Sg@uw%cm*qzAJ%2TbR&wuD~q~<iL!zR0WQGvYxYg>82j)3{+xcyEXK@'
    b'Yd?t(0;rr4=h<sWj4I%IdzsC%b%stR|rgI?kECm`!voVfNK;SE&?|YF)D~enw3xiofNNmF?YP9Ped$KGBMPlP!8?'
    b'QGqPJoo?NpG}2*|F0=I*91*fU@qT9SuczhzJoSCW!EWmTUwhn%Xn18@9#vOM&lq8Dve25af<^-*=NFBgh}?Y1$(q'
    b'(;ji(y(ESRQ78~CqR1$xh`zUC-x`7Ax2G29Z=4XA$Pm@f*%*(3#mLv#@3@e74LjL(KyV}J25be0Vn4*`v5(iQ^OP'
    b'MhlD!>()HlS0U9<82N?8~-s)j7NI}<v9u66e5vKSYjoYBBWY<jqu;UM#YvM&e$IhhShmJ<h<R6`u?U{?!n*E#I(o'
    b'@`6l$c=e&Bs3=JUk+K5EN!xY--2Ik_osYV4S5P1j+P95N&#tKAa~eMP6&|DmCW1IDW|Nbl>8g)GtI7fbm|SzoN2c'
    b'Mbm)@*0gG|y?1t9!y`T9{_Xj7B@78HzJ1$sDtkZ<1{b|krnH?Zmy~%KIdUu~Zm483>n^*kL^L;O&H|yi{`kn84hs'
    b'3Aj|JILuU^o7Q9~obYaG2~kIsC58f5m&DD8<{J?Dd20_wX-&pJI{f&sxj(ED!1V|6(>%kNYzG%>lNu9VioNx~C-D'
    b'At%;*VnWHMZQ;A=_o}mrBZizZo^;k8cm_Xd$Gfu;l<`FOqzwM2KNBlH`NDKV*<&MRN?F{4rYy7Z)aR*zEv*Kd+#?'
    b'1!b`O5CgAL{<99QNk<eu(E$QLp)m+ZC;o8AAJS&W&*m|2Xk#$vn&j-Qx}(G;~TRS<@OcDN{|NEwSlHD&47lKC7eq'
    b'ZAZI1gdmR$i2!Bb>&>3g90${OOP12l&{8NluBs<2U4q0)$j={B<2E_>Oq>?*Z72SrVHn>qLHPjfi8vitD@FLSyvz'
    b'7Fe)c}=4(&-q7qE{(qm;1R83gdK~XyF4S&_VfJH(Oa3{W2ep9eg<K$JPz6B2B4ln-xeEK=F7&D9UnJmU&u}?eX9p'
    b'y?RszG$0(Q|*SB_a_ZhJ3vPs_suQA`}axW!ID=fCy=A5Yg<<IB#Z#RgYr=B~l*2;R&-Ckk4=gqFE{%?Qq>#x3)iJ'
    b'1LT0n5s@3#9Y_hNbIMZzB8rn9h$v%-275E?J2NbAl<Q)!&T--t)rT0MGN9bvthXm4facl`a=vGf<qbM;qq+mUW<b'
    b'CSC?5!c*bmx2ka2Q^u22n1H^#|AWQaWT_O72<j7Pv?5JQ#ZLmut8i4M|6`+;(vD9<8}mO$xy=nvH@bjp%0L|Dghd'
    b'7V&0WGJsj+h}{D`iPj&^BU*$bXg2$Nv9Ko^~rl&cR%G-j2q}X)?nD5Aw#Tz#e1uB-Y#!IS@2D}i;c3YY4?LkA)Cb'
    b'A;wTe##NU*k0bdDpcFDvNeiHf;!B>qLd>g!Gf_p%8f(==`M|n@U((yFFf2#=*raRc6xxtp9BliM2AYi)}d;2Jh@!'
    b'kHQqZe~7#+-{W=VHvc7&D78vlx$&#rPFDej1H|%K--WLyuKu?HUK%9t6H7Xdd#Q3^{ikY9N)Tyv7R|bf#e1=S4tQ'
    b'rK>MNV@%ib)p(514^$Zzt_j1yFJa3{1ce_u6?(p3YA>XO3G9bUSd;c0D~d2Iy`u7bPx>zWeI5g+8+uKpG!{^)#`k'
    b'4e)B*RKs`6M^gn{;hK-G>zFPxI9)S(hZtzF0=9sO<a7;*9(|7H$j<}f~w!+3om%#HY@2X<DJYfUu@IXy9^r=d|#a'
    b'SP&p#PQVEAvs*_dc&x0JqPZZo?eaz9QUB}_2CA5hPcK(-FlLC13a|3T3WC19x?V2IB5s`Nj(jWqO1w(Ns)<+n|0n'
    b'(#zsbQU(y37Er`3gn6~N=m)~Nn7xlu(36~+>&!>7Fs!geY*X)UEcucgwIs?lNJH(O;K{fqxbT4ttD?NFJjwq@_Fz'
    b'Hgp(S*m&8Ddj<N<DKJU!TLkwkNX9JhA7Po@l}@ssDl*k3D3oVY}B%>_!7wBmU<m*#jeNq)88&^aIg8$8mWKJD_X?'
    b'I{<S$Sq=kh3Ev95B;)mRBtK^a*~F@|Yjeq=-!`Qu!{mz=7wG(r>?jl4&O~+qj_OT9Plw$In<7pRKJ$3C#B~fCl@H'
    b'WQgZS6`Yd%apHz3*jE7h&Qj;?tG`3}2VzTVt`|AY}+Y-<GM2LDI(Ec-4S4+=VR$-nzJhmr6HUgBZh_a8DC;9KbLK'
    b'L3tG=O28~l(B&|aqvM?M!>7L;lJA_+1K@i<8=>mUcIT(1L43w4IfuS4}GB5@9^<^p5o!!eshohkfHJK_h{I5DKff'
    b'8YWw1M@28hiTz|}D-{kB575o8vxObjTbU%xS190>m^+19Adg9oHX%`wctDzC_r=%Nu+~+#r;fzsTUp{PLZ-lWe-O'
    b'H%1QR5CsIGSf;hR+Wq5BQ$^mqL)Q`DcGcyiv;kw6%QC{lM@2Z`L~EJ`CSslj@ue8D%O_CfC&r6fg9rsot}lxc1ZZ'
    b'JKb?R8u*|E;*K8osN)GSh%{@&6A|uZ1MYL}fgvWK=M`e|RW0?%!e{A{!52|4E!gU@pR&ean=#c;ru!)di4(*y!wS'
    b'c(VAo_{7V?FRMyhq>;mlvm{Kd>)d@cSW{;W!pkg2MHY65>tFH|_)rjQ}*#;ZcF5>PrBh90krl9$xPA(SGhbzKLIC'
    b'ph=N2zwEKy*d&eLaL=y%n4DH*hO7qT@)+@CIb_JNQ;06HRGPB>Z(+-_F&zj<l0kS?f*V^!E}MMsbv|2C3jvyCWc*'
    b'x4z^iIQNR^wu1Y0*UWY*~q|~HMRV{p<nvr}9+{JhC_untSOE$;l^Iu=iOvcP)d?u5jv9FP89qdR?Ln&I^o-870n*'
    b'updlp^+nO{f-P+uG!Cp$>X>eE`Bfo)K{Z@!`8b)@D6bk`uz_PngL7LfR06g9wq<Whu=1IOVw8aep%D4pE-P+F^aL'
    b'E^&&;IynvWx1DN9@)M#!>XbkoFc4`|B|mjZt>_7JH+9&c-1%sW_%pjwtw9Fa=LwF5eVKOEXNcJ21p7~+hijms*72'
    b'<EJDcG61LW5(sJp;rW-`7$lMz#=T(JUza5o!eWXtCavd*I;><O}iuH@}uLeN0T+(f4nWn`H20GW1|oa&UQ<0Oz>4'
    b'kTg{=-Jcl@Y!X<zKtVdAe<z-$)g>M@jIUCLx}OSr#yjQ8die=!lG=JoLIe->U0j=MxD;r)J^rk;NLXWmKa*U2&gQ'
    b'%SCl!Hw>|96@NBSMmIA3I#5QI?c<`&RFUpOF4%~p~pa<C)uXkfM5?e`6pzm=Gn@jfb4xdrNu4aF*hZo0uHP@ERwI'
    b'y?H$y{49vl=t2@hDl1e}R#oMsE1N?}E~~unG%~>)`^Y+{ngLwbLG}{SeBm0@4#t)P5se=!GI|gr`|ui!V}P^6LeC'
    b'z5EQiys+dY3$?0s<5(c;I>0(;EE6P-52<3r)xHW@Q?kG*m~~L;DxmhMzt3@mipj#2zJP-Wo3ikWO2hu@+EtB~WhI'
    b'=}46aPoyw)Y{Tb4?3R#X8r%Gcil#}O@(#dG>G^BOa+@tM2^)$JqZ?=)q#180wjb!e)Fw9%Go)Rh57j_K)3a=6)a+'
    b'nN+dYH>_pQQ&Z@Q3vt^9#|u$L9AlN{Pc8rjcpf4G_`~>Z0`^!QU^fb<&@rE;2id6lkQKzQWDq+SeB}9DANLXG@(8'
    b'i_GIZvW19oNEd)LFg?V16(_s#bZWF5LxhG7efz*^;Ll+{fDs?@iZO7FRuQ$S^%PUPeiGks89f&K9rgK6}N>8mxW^'
    b';zdBj7b`3v7U6$28d|y5~l$&JVp*b~o&wbcC{?fCIXzFG>daT3Q!z?DHs77J6id><V3jzCaHmNd3w38qjf(0}E|{'
    b'$7o6kbe($5r1@0gmQ!Zf`gn#t-Dth?cF8Q(2|kN5Dj3!pR<#snT%GKCcd_f`6`rz(U!xuu9Zf(nky9l57<QQ_OCA'
    b'H0LFV`zwnNojQ`Uz)W$hi-pE$=3e;?a;eW325<HVN?yFbd%SniJdyP40J`HY#*nE8yE&zSj)N6BY=0FIwJxJ2?=D'
    b'o=1t3L$Z>e&E-&l7U|`*A#{Dgj71Lg)W`1MB_6RR@(Cl?ls{TDKeo;`Dz@7q^_GfEWJ=@d>cWwfCWgHX)UGH6%QN'
    b'HR9;akr~(g*vJ4n2R8TmLMRFhMmEp0HLrs)aftE$d0w2p+3O|6%!$yaiR+u+1NeR>Q0#Er~!)xXODVg+&Z-K*D+T'
    b'(Nln;DFm!T3xDgYrmkQ@(CO^E_84Getg2iKxG|(_9Y9a|b$@=93V*T1p)Ml1ED*XgZ&&rwE_e3!74h%H{3pG8k2d'
    b'H31T~)TI;A8`XI1TbdO@eMW#nyEw`&HZeS=%$5m>Ifd_Fje(xl`<{AP<n5`Ynw~6Oogeb1jkGjBp*7qlK*uys5?I'
    b'W(hyvSH4;0HSWqho+Ep%eEBh7%NynA=Cts5=nSP%O?r>DpR^g5YmmOP3Y6CeOHkc}LeNlu97sZ;Cn3ca~KJng?9E'
    b'j{Tc#sc2~A~@M`2Sl;E5;CByfjl|EHxPRP^iCN;=O@cxjM+Hl#Y?KGw+Z9}JtoFtnn6rGW~QDYG&^-aSelbMOzgx'
    b'tOEPWOWPf}3FPbT|q?s>N%LRLY^<e#hxTr?t3cbWy(|+!mg@4Tl_$-<^Jshr(a|b^wAbZNdP<eDbQ6GRf+E8wOZ>'
    b'C;BIL^nreXf!|n`=zw8k4!kWUeup*^8OIczo=|d(8N0<OLHImtI3nF&b5{f~$bRBA||*Dx0thxX(PG_A2x}=d^Nw'
    b'-Mr?iabBoc^+m`FT*+7CE{a-vvhW*M`PzlfD~mt~tvR(l4LwmdSP><72y>FIs-@>U=QUL$n=(*hT94o1F1V)!&QB'
    b'{&6I?mt+!w;BKnGF_=4u*FB5-KM7~DsIP5nBkwUkVkT5$1Aa2H3KxjOxv`HPvq_)Pu+(H>%Vnn@^jz{~cGIFaRRq'
    b'oy8r5wLell@v=(Ju`4!*PN;(+HFfQ3uR_xBlQN`0ZRjWr_}e-sHe+c?0|t6BlRuA^#hyc=L}ehvMsW7+uJo|NYGP'
    b'bno>eF|2fTRB#r^G<x<!+wrNj<k*-;~0hXpGx<<vx>1+`T+Ngs3s*@214h*I!BOcPH{v{XSTj<3-^@|)Sp0{i2J$'
    b'O)dyc;sHJ!9Q9<i-tTkm2*0zjy@vg`n!7CH7Z!G$EJz!P+%dPaHeDrYxPQSIQOGp*OfLGxd3(z7O<76WA>^*Qt;0'
    b'8n#Ki7F9Yt-9Df2S<7pj<Y%gkGGnJ;2UMwcGXt)lW)(+3Ozlole_`M*X{Npw#Me2Nx5pFpCxqT%yAAA(Y=wFnQYH'
    b'p)7WMiBPRpYM!~W>Kk^26?W?*A<%q4tSccq>))Thv<)LS&izO##omOM*y*yX;9@%JB0D_I@8dFJZe=X37!IrsUTI'
    b'gFXZc&r@8@$+V`!eI*K*G*G-%mJWlN&En-RKP=C>4vLHG$O2U0hRAVp>drG9|RtQ*0?XyDPy{puf}6&9t1_@^QH+'
    b'|DYz(|s6#Co4;sO>D0x!{sw^u%^y@&wmryZ?U+V&v(v(d8K93<A?g}hh1<fddp(|>Xswy957}Q+rn$;D|j(fsE6d'
    b'}A3*F+Ub4L9b=;9KA^*89aj{{DRWIrA7ZkMX(lN`R+Xmh4-K)oq&rFC7r?m<wg4PTAIp!+V{wz|VxEOxx2lu&YTC'
    b'XO8z5Ad4$KGn+E9Q^WEnorgg^H9Ku0;(jP|cR$1tRqX=@C8xn8j<DE;;=_z`F_KIgLDL=kjxr~5`m9|*X7`BA4~X'
    b'fui0x?Z2+d@0*Ern{)7%(f+#GQ@zK4BdAH-GARL<xQvFg1r)NgRGosEvud>9;;=a3gLU~dPCU1uKSQOqkLyfF2hT'
    b'wE>9)))_*o`;$Uc!Qq%({s=9pktb6B6j$EqbD0rR;M^II2MjO`GgL#UA1<dJ>@(M9n*{?>hDR_9+ZR8RvqPgS*id'
    b'TmYOPS@?qaj+(gt(d||wX{u8%B*elwfAg>erm&!(x%}(2C(&~<7!-3P>k%t_qDF=#Xz^J?>-p^^WE6V4f$`trP4x'
    b'C1KOXR~2xUM>9gbUkKPn|mcphL#r4_Lo>Udha3%sj@-W6V6p%ws%C9^+T!_=(vV%&UCA@<i$5{B;oc0rzDnp{OC$'
    b'qbb5t6i(Op?WsU3An`h=u>cLAdr-44!DCF<^3`~Zy78d*T$hEaVaNf|7gA2mDGDiID%>xNDrleqs%k=CK-{X}qH='
    b'XnXrVtcucRndp&aAd^Q6X}9TS15xek4)!$4_Sc~XS92F{C622A4i%Xuh5?o{(_<YWAOv5(Tle);_Ui<!-s*^JNa_'
    b'Zd^A$TW3>YV@f}f_e*5h6UB`XUqUO0FiMZtS%c3F&4KB(IO(q^OP}~&=XIr$q1C4BI*Q6d%A4K>SU99NeskP(ec1'
    b'OAcCZxfp;`nL7V7)%oEB+r)d=%>T_|mW2bC;Ky=wr-%qOf$67Asl+}??W^X4c3IrPKEoHt#o<O<RINcBVu(?owP$'
    b'0OAoq9)}+6=PI1ZBqD^=8~rpArVdHBg1Z#4be(F|!$uq2Ff*^hR~$htWifTMV6nKcftb&I}ttlT}T!hfV<rtj$P_'
    b'g&C%dC!V!bPflp0!<rcA&uTF3wl`0=FNOeWqRFY+j_zirY>Dmyc~G^9&Lhf9+Fhv5KTD3#KbmTLI>FDKa>|OQDXL'
    b'M&<2BwN$ZiNx-JNsF%ouy>u?qXT*A{4P%8p7m@LQ{Q?*V}klN-TC*E^uW9ZejfDar%>mRWL`s#+k^+hq42XEQdt<'
    b'92yus~7thGovvx8Z)CYGa56aF*6#EkkR-j0QrfXK0}{3mGeTVa4pLQ7sfd7w3el-YUV2KRia>$noaUX);=zc$-rs'
    b'hQL7C3B}k3;m-E$ljY?OXd5ma=g4N1-G%?k08i`ODGB5ECWDZp*>Ohutr~_Aph49PJuVFgkBYi$YA+WrN3YZ9dR#'
    b'4(aB}z|;0-B;Zubd2_UZryZ+=E{i(hqqc1CKYbT>g#l8g}{O#q)Q+XI5ioH9oi2g!(h&G>4T~jS;Ad(0Ovt%n0O#'
    b'Xr8(bW>iBm?%RxNAkq!hj*m2H!%%(gc%WVlEMBjG9=eMK`gppmhCSIfLv)t`=};txsE$w%A*=NcXzZRkqDia+BE3'
    b'^@*9VmihS}(jYH&D3ggH&5pm~q&MgZCB30VR4W`d@nEM?wqrW$8E<;7Et3f4J2_CU9Y)k!~2kddM9UTG$5yk0_Y_'
    b'Sgq?I;8#?9gyGMFtZwuq1I$G+7!`zN}VRn6}C$GI|`@(c187DI{~`^I(M*b3m-sCA#_OWZh5=p&@pbtoDlnI>I)I'
    b'=Zclk0>qA{VEKKaMRzOw5PC<5@ItkmB=0juc6Y5KIq)9Iq_`i|z$Y2wYT~9T0SD-KIM%ZQTzMXoMjK?+`w=`4rmQ'
    b'kKeLNlW$*65NAl*6$<!<wdk3~>a%8Bq?@9Zfh<SxY`{)e_T^M})|x$tV}|-5;_VG44;v-0^en_&Im{oI8Hbtj5f0'
    b'JXTiY1AhEOQll=b(D6DfSXDQHR%Kn6yr=?IE8di)U$C&Q3g!e8G|@xrkcYLd7<8)gi|PxJ8gw;ZukR-dJrM?B!)j'
    b'F&!Y{B4p-)vI*oO*287TOTk~gX;9P@q8542Q`t7^?k9+V%cIVq*4<&{iAg;=GrCtY!^D=#P-xGm>u4X+RgS&4@0!'
    b'q?I(RZx^JWJ-J!^I89XFbn&9`Z@C%GoSI<y*~*TM>}T66=D~9s+nEv8u)y8csdGn0qh41k#01dn-wdXAiyl;z*C)'
    b'nGGPEly~MIMpYpt)aLvgDxC*#(BdEt9O;iOw6}F{bso7=1REYH~#cjY#W;piL(}E_q+Vzh5UI^-^G1caaEwJ<w-='
    b'PT=G<|Xp+)7W)XxeKBoVEfcqkbGa$SLpQ2%jelk<s>IKV$-O8CM<k0090z#cS%}k>R)`!#PXiarFKqJg@-%cEH(7'
    b'!q37$zQhj#K|}U531|WPp$W%0x1>5{E#ZU%@ccm-svl~1%C2cjGR`fvUHo*jG#Gr329CN+vPt(X<iYdyKsZRl4n!'
    b'V77WhX~h-q?dOw(5B2{d$qCItbbUF~}62?`&$R9N4uNr^{<zl>~eM#{3NPG%rp60%Jku-maEE*Cb{8k!bF6JQf3X'
    b'yP&Kk9vQ?{-|%FJ(+Ym#>M<Wmd5eG?~?PJp)qG@%o!SUhQ`cg%v{D}<T5@W$4_H2q!$7-7dYv{D}dia708OIG7P='
    b'Il_3i_ugX$ZO{uC{Pz6dIHX)SP_iKF5eGw*uuH~!o7>KJI7-S*qQp>8S!q9225k&>m>k1wa@!-3rl7Z%q)y!uNT#'
    b'GO8uHR^>Kh^`Z<V-1_<5yXEOf>~|<5=k7Dm<mjkbFo{>Ox`H+7pHJRG?^5t5>@!{3dve>>tbh^XcczW6V6pXHQ|J'
    b'StaW|_CU{zZ98G-bf+lhi0RpJw7b&G5(6AX(+o3#SPAitrTX=Crf4ohyxt(rS+bZg_joU!E|1Z7adPTRi&!mLb$M'
    b'd2_V$E*4VGf-1o$&?Q^q{xg}?2PN2@d9zEhmg422WTf@!h7JYOFaw!7xZlu3_&c%Nd$VaX6@LjL$}vYDQdO|xUh>'
    b'<X;a$LmbzX?CN&qKGA@XZ<w)gz$2lPQ4K?c3j+M9^)}gVWn9md+M8lxPFK4Z*F-)b8e`g|NRvhftiGGJMaOvMf`t'
    b'`BdTc1ftmM1Op`;C)0rwSsG7pkJe>1Wt~LQaN)OOq%4H%OSYBWsJZ~2Y`gDR!;G@V^I`~GzGU9#2W`rF{n!6MySh'
    b'M5=d<GdNhcR9o2HT?i0F_UDII!>Nc!KY`<q`ZpRrIXsxiZaNINYcwPMjDHKTLf;#l-7Q6+an0i@w;ThwXQNG=+7O'
    b'9`9C%na7xUjG4!nd5oFIn0bsx$zyy#j-S{Av??np0;oYzdld^sSX5rggzw`zxfgKYZU!|L&JTSpoUVBhG^%WTui}'
    b'l;Uxde?Yx!zCMxz9_4ZWghbSN9oH7X38EUVh{B=cDr6kg%i1tnDkwI9}X-T0+nYF*c5={}N=;nC!hs*!b|;EqJCt'
    b'3Vba;94oJ7<>>msNg4f0q4Q1CMYBiN(LPYD(wf}x4>i2t7Ma8&)>h8*^HUZ`22~i_rk1me9w*alpm;xvMqqdw*w)'
    b'sY{-W=qUo##=$UHEf#A~(b(_R7aV|;T(?mQoc0gwL$|iT+lVvl8jK}E?XbRC{dSG_Sti5aV^=hE%kC^K5@j4r*Vg'
    b'TqW1qy0`P}Ac%OZwhKJ87cD)lvlyWw9qTv6ZshGfka8v5q26I_h57QkMMtr_>ouyGwS6%nv$WZy_tnnm5ECU8c!0'
    b'YsBx<lodzQKQDHk$og0&vMSrs#2G>j<_eUpDBA*v83^ORA<Ka}xMt&SGy_#j+_i=x|IuA=Oni2LK9Zdq4L7c0pz-'
    b'|aPBfwZA-G1Y5%r4^%c~KGX)>y%iV>=|8Yzq79;j>EnSrLkY_1l*2!7~n2dW66em~UD#&JSUS#sBB<LVqI2SF?d-'
    b'lGYWGH){m`@B%LyNzgKNhhdFFOEAJ>I_Pm^yCxU?t;Imf{VeU!Vg0h*gpICM3e1)c?2Ts59!=HV`emFMq_3)W=3O'
    b'XG#(?P@lOEq(?|^$RAtfdg8AAjos$gz2Y}vw0|@U_;}<;O)DzS%%fNGGMRQvVr$r-#l+73Eo$>y1z8bH=ijoDj7O'
    b'ZqlSujrvuVA7QWhk1au6XHSMK$A|_7#p4YE}sRSMjQ3g{z8><!1yid{_HY@=66xd!ZCft*f$W0^yVth31e!T}q#M'
    b'u7M}1aT#zCJP0(az6D;x;QsOb^XcczXv~bpXU;aEi5rMaR#e-nZF|qMVM)*Wft)v*I$GN3bf!73c?2{-IR=EZ);s'
    b'ECd5VFqjo9#P?5Kku&XuAi_mpR}Ug-I8K2Se|{g9`K?#6v@fyk-e#zd>Z43y8_2@Avp6m>I@pIPr)nyH$JRTro9o'
    b'Oyxh{Ei~S8zH86op*Ms<=IKwE;wETjZs8y6y!j2DfJWuws$?vXw8RJYtz*b)3f7f$AG{DJ(sp^hu>7cvKVJZ<Lfg'
    b'T8DZ^odCeYb9+X{gPo`a7D32yi&6u@>-f52O?h09oiLIiplOuJ!Je?=|ON|D?fL`=%)*j>&p3!=t*)P!V8}*!l4?'
    b'It^Ym*&(Vt%s8fyZmAhXYEYx|3+z!S`|M9GbO2SX8e=ti!m$Psf0=M(Tlq&!|tvH5(ys?3?_U5tRF}(Q!omelqwn'
    b'=tN{sc1?(FJHU6gIb=L_N^XgXB1V^d;fm_T{wP1gCTzb-=Gi7Qn=!K)Gn+B988e&l7}<<pk>jW4XM|zHn5-1e&=n'
    b'=FrD#Oe2wAWa3R@Pi5f07vphBvI{RE*awI?ek{m_M9g36e#<?Hbn9wenS?jxR-rBY4@4FuKrya)=7i)R801}{=GS'
    b'1_+^3f|P3`P_G9$;*%M7|w&n@B%C71*$9rXJJ)_4hIRa#;)RF;Z>z;;Jrjs1SLMvE~K@mCHKFH8Ljc%cKKcM{NdN'
    b'kWXw#)XEGUGHXINs-ZMj!3L`>H)Lm~WEh5Q$>ZG^Slv|J|6(XMvqZu70-FK$F*A&fQjSzh<F4U#Lj8la~|Aaec05'
    b'$D^Om~8+MeNuEZJvO#R%e<JiCFJK(>C)6>lrPsRMnp)SSzXsY2C$8_s3*Kok1DaTu<Ey5ogC#*^?T|WJd(pcX4#k'
    b'Qzw)4W;9e?0OX7Bh#3D6nL@uZd`8*z3m~=Ki2ZW>h8$?73eB9ED@`87lvbLbF;#GFWK1m8nDIPWo$R;=a@Zr{rz('
    b'iPCmV!L-E8E5u2&uGOvTidhSrEWUjjW_LevTH#MAAVp^069JX$mE#yHw=s?N$2n#yW;Hcoj=BtM$SdWIbkbJ_wai'
    b'8!gS9p!Cw!ia58)nK;Wcb4*+h<Q!vJ^0lKehO$UU$1(azZApY<x$6BXDX+Otm(ET`BUCTPWuo`IZba(_rui9CZ&n'
    b'4+0?!8BTU9WcHNJw9e-db9@c*Up>rnu3;o^a-*M>ugCCkYg<@SC{Ls{i^3~h$-))p^?0Uj6y9ZgX-c;#<5aFMOl&'
    b'hhKPSERjNclZu@o;^=xle!S4Epc)Y1nruGP+M{`{H-+sh3h*f6Qdx<m>(wd;)v8f1XZsPm6~GWDj(mEOFoK2SUWu'
    b'p%wbCaj%oOCyj=3*OCs%ID@af=ae4^bPhYkJ0nf0p<J8^QA2lNchE5$7yc*zr4ZzA{@G^{gOu_=Z7tukKyS_eYVP'
    b'3S2D_0qsm|Fj-5;iI(uSt|ME!{-L}wH;42X^B_jC`VxmpXv9z8LKr)hHZnmT+Ng*Cm}_Q0mDx3CYa>2<o_&>S@KP'
    b'dJ_tM#k%7PdS2yatPrc5i3n`2<)=A!|L?V*>`izrwTjBXr$ah9?ne0%w)_=##dr8eghppv1Nw#YhN{m5@8qyeh>;'
    b'5)}a>42RO(17Y#1gce3V8dRzjyR|@ZG*5K_x@-IPUJY39I<1%<41=D^ZYrmAf@O8+Ez0k67iu;^Kz!Vj1TFFYgl4'
    b'~FK0|(;?$z0R0=J&abs;vDwP{I!@-}k6$$5%yI)m6#Eu*Qc)g@q3TUR5Fp3kCZWnz4#`lGmQBzX>iQwafkU>F3O3'
    b'%uL2-G8reEZh)>3X$Z=Cw}?Cp5CPEFdWk5<p7LZVZPe*3T~So1fChn@7s9q3A|{}WWOvCUdJdFb=vffZ`xEY&aip'
    b'lM1DfqAgPo?Kni0|AutPNM6j0HXW~-W{!h2M|@32<D!88Y9%n`-yd&;x0l*QiC6v%t(1=#^XV-0)iiEzz^rKaawC'
    b'fSpI_SBz{kd&eRhCsfCa%ZSlXtbf8CP2v*^{gMwupP4WaI-1(q+h6+$#?`g8OiZ%(}N^A+9|rvThfU*qN%KIguJe'
    b'H-03)7ou<eia))kQfX~SWVed;u6GDMZ1``3Dw5$H<_ROGsl{=uEJ#=f|!}m!OZD`H{(CUs)C~Sm1v{Vguca9VIqL'
    b'#Lq=E7V|w1sVEu&q^}xBbaPR5_Qayj_emZ^6*B<911Xj%mIF{3uWw^wuW!^sZ7)L9W!_q$6Jol&r`u?NkwTY_pUm'
    b'yu!Al`%Cum-k<+CGClXqm~%4boQydqV`egDCgYJZ86S}2ClVP>>Vk7w1G-nxjk5H@N;BmLfn&htz}u1)xG)YK_B_'
    b'9WYKIE?f!AI=P3-vdi43}yuf}7*TwSeccnhvxIaU^ps{EiSOYSkhY;>Ufkh{vsqGqc0ea`$!)vR`Sm+_CxWi526Y'
    b'xsg%SFZM4=wnxfhQ8F?S7BHbIK_Z-T{6$ZhsqU-VZHqZhb?*iP4vvzFTY!E{*gR?_j~3tW-jA1J7zE&btB>sMo%w'
    b'+htDxphp%a-8_i!kA^tdav<`OI$Y~~n*eS|~r_U&^q*?|m?Ag$)h4x`C+tcMT?#_0gN_*-9NIf^PR>{7#G)r?$vs'
    b'w>=W=IkrVcU*PGHdsUF%K$Bv)eQaQUH4mJ6g}tO!)TL(@a}C<Y$W8%}6s^5eu%VUWK}qoX%9cV<~n_cgj+SjrEp#'
    b'kKSyHn3eh+COhnlX1-P}_5P%}k~5d_2>O3UJ8j1MtEIXT$SP}3CmY=n&bV26>KP&Kry8Uvr!0eujj9fKqnn<3u8p'
    b'L59A>QAti1#7$R4o5lg-MYdJ*cuxgFroRMu8hC#5KxC8Mr031w+4cs|v99In%xNScq_0<R?%J<aEKP5pN_m#Lm)s'
    b'?{R@WwG9w#P_ccwIUsC@4&G3*r$X4JY4c9@2JNr&61&+%J^PyhUG0A@4Bo#wnpr!?uX{8;CS61Wo5kB<G%Fbcz2l'
    b'Rvd(i^=eex&T-KS-nE8xH$!Gi)KYn7v3{P>-lYr9#ipn|ls4S%lYw3!xP`nfkPTg~*)Q#{J5V<M?36lxSs$ymHB^'
    b'Zr&SM&AenZQ(=qV{}Vz%-m+IIW#lvQZ-N8?O{ZT`*X-^L#0s^C9S<Dk`O9ScSz$I1Qyj8E{p)MwDexC@i2alng3a'
    b'S3)qa^f^<06}XDyO<a*<(sv~*Dvvih(BA~75r4mYPCsTgV`eixlg&`{WYQ$ZE|2y-5M74|Nas=C;%`JShYL;aK$K'
    b'7W2hyf&3?RO!>S?+FqLoX&rhHXIO~aCq_KottpK!MfMUyBf0?b>=!#z+W$bpEY0s1oZ<V&ouE(?a}5bx(F%9W>yF'
    b'Iev}r=01QD)=E&td(6K>4~s3Q{PTvBp~B-)f;g<QMUjb18A7)3xK3kqbbrfV}8bWXj<ikkaC{vJDS!CnGIQTcd}w'
    b'jPulvK&G`CkMhyLczvcOQ$Ea2!kKC2|$7W*3vUb5K^B{-K)BY*f8z_Xb5D@ueJ(C5_nX(jUYBFUVkS%V;?CEA^Oo'
    b'+&~_sY;TlLTut9^j)otmPg2jbU+QrpY4I8`Tnn2iuskEn0J%dZj|9RM(TihuMMZvM39~VXg1wR1-H%ww<Qp4tWIB'
    b')n-6_`<Ci}%zDG)s3%qg{%;8c2)&qm@CN6y7-{+tzIC=VedgocGF~L?x|*4cnaP-$jG4)pnT(mqc$`eed*JwKGzR'
    b'x2^L1H<C96w_zHyG%O;~GQIO^R1K+P&@qX7*mMClcP+kr1&LnW>+P+x?`z@>aO4#RgfX9aViUuh<ll2mH~BW6{=3'
    b'txI(Be{}NSDx_UF7UFHtnicv8)dv<zt3R=S{7Vam8zAid>&Szt5nG}6S59DPSck(FUG5U7+%3bR+UA`nJ5BmB4qh'
    b'3a2PK(<~jb&493i0d}eLQFx5B!1;@l-jP`-a07?h)7M3bn+q+Y|UJ9C|kptP87U(ZINK4O>)8#Es7P!V7XLY#dG{'
    b'FPs_H-GH1I@+k^W=z?S<0zWn9y<S#wjm?o+FQosUIh;hfS9FM-{~xoBDB%lw)y^b=*>~&|#`kX=&E&p6W&<qQ=(J'
    b'yjNlb(*23pA)vNPOnER7<?}k4f^nPrvL@7dA;&h<xr5|!q#O-y+C7f5;4_2q2)bmnK)+(isA~#M2zp>LD3S-#Xfv'
    b'{1*gW-VwVhe-IJOt2rJAnYn5V~+8K^_XYRCl8LV7&g@&59J`+ZUk$k_}_VWW)tbn1NAwkGLYcsHI66T<)*Ev`A$f'
    b'DE>yDJMCQQa0{~JlUSi2(%Q@q@ZfB!*2RM<+zxn>hZd#S<x9yT8gO0Ds>~dhhK%yrFtxE4_l_*p+IdU@w*evn6|L'
    b'(NnUH}CPbYEvWxwAK1TB5z~&AabBBz%L&n@8V`eXA_Ture7w<9SCz2P8dx2_dR`D_{>L7%YxUy!t@v0_}HE*2Lq6'
    b'l5x2<q>t6(GFtH@wh+&#Nyoi4|A!)wqiw5KW^BA7)zka0j|pzAhnGr^+x?l?z-W!Z4^x->*X1lwmD&Ez6Rruz|7s'
    b'K6lXw<rk_7RPD=&!H`8DJh%tJilCs@sg-VoC%E>Ntm^_M%8JG{HLpuQVBbWa&q+O>Pd{h=V&*SClfUTc$%{!gisJ'
    b'uxy_9xb0V|o&3Sfe0g;;0D;`Q{TlbPheE#+Ld_lPm?rAdJ=5FeUxi&)X!%wVX#_UZP<7!DfooTe#{SZl<}8FfabD'
    b'Yn3)xc2cN?SS|?0_GylA%UC(Vb%=s8)9k5$YQM!ms1zQ-V8gHN06y7V@#a|Tk2exDVyx3ehP->nGDBs9xVlR1U2K'
    b'Th5e2sBj^icPx9$TGaAI5$5RHmXYIbr#=G;(UpxZ-f}V6H%Uiq#E}r-+cg>R(Y^DPKrf#tt;-xyX&aQCN*!FNWVg'
    b'vbi3Nk)tBkY)ZGmx#dz~Y24o^A#PbS5K=#Ix2(!arF;Q&ksN;(#*vL=yoQ!&kxoz@D&f31lcTMKw7&^~Ff0X{nH}'
    b'd8o@z7TVIRpqA=XR%a{7ZtthQ7gnqW!e}vk+|=iXo(+q`CBrs`X3S8A6f6t=_YC>*sk<(9;9YP2sGj7(cIN4;b8n'
    b'2fH^$r>W9Bes4&zaB7$1=1r?D7XXi>UCIOa+nR$2<paJp6CRhl<I=8ac*4zOJSg*T;hP3TGC`+n*1BH-+cuo!eLU'
    b'vFLstVF6>sDLToD;ux&xZ|GYO8Q<Ah(Hv&fx$Ybsvz`K8Nk^E+_6INs{B|EMqO&nMNo?(D14vS+(9XtiWj9)LB$%'
    b'bxW*Q;40IUyymZooJnFy~!f9Q66TLB#jafdYA2W+FvlyQ{b(Nl|<Ov~&-OZ$gA{K~OIzibM`8sc>Yz&c~GO?qlUE'
    b'}l=GFmbtR@4nb*kPmcVX3n5e#CkSM3kqen}yK<k*>OUng&^&<79~_kk-kb%zA~$u>vApUTwR(Jv@bitdb27?A<w!'
    b'?#HY(7eZFqaL|x7GgCzFE;J3&PEQu^IduZ1D*e1gq$qaEMw!gU1JIkhOekxrA?c|j2_kw!H7X*Hc2`8I($dU}fu>'
    b'Y0*vw))f)1bJc(TM`3^dzk1$4ZD3^SU^A<VGHv5EbH98=p(_B>L@*WHz}pt2FNZwW!ubYr7n|CD{hv!~k?<7~%HL'
    b'oP$!Zn56?ERVKWlLgjeAt)mSeup{>!#{5Ohb}Q2()lrmjo9RH$=m%f`Onl`sLsl^88_|eY{YiRqy7vuHBcv#EH&_'
    b'bCwe+P5JQ-?jzPZgr5Viz0_vMGt7IHG>YhO}Qf@Xn_B4GOXz-7wt{z?-_*_Ra*OAP1By%0f%wo(e#^Yo$J^;s0BQ'
    b'b);_bQ<KK$T75*QyRUlv3g<3fF`T%20UFQ00fB<ep-bh@ncaE}>Bs@b{M>G3Zjh9*5z(+Sj%7ecv^;Q=U_z_L{n2'
    b'y7XZWp@5@s6_wo-l`e}yDHViOpau7eg1L{(T&)XL!^$eb8(uOfh$lQzH7*dI-xRLGNz1@viYpq55_lebLlL+@3gH'
    b'F1_$D}v`2Shj=hM%b#h6))&(Fo6E(`~%O}GIuFe}Um<cw&3BPrU?Tbc|CbTI<qCEM;HH{+o4^$rosmim6mX##5kM'
    b'A+U-plbGXSqz#g3nWB&5|lpy<V#ifkkLRrH%)SCvvhR^DpF=J)H9XSx>6JwQ~ga!|29{fZcll1FQ}%(2&|vjpK^M'
    b'x+yc!Gi1J#R-U`&)Qa{3bny;YkdUvB*0<%Umxu$5-=y;t$*C;o*I%m{>aGg<C0GYRxuRF6Ck02L=O;d>Rw`mRa?x'
    b'bm=&>VbDEMS_cI9WnBXcouemanJWj6PoPJDb`w<rvtJY95w)nxi3>qkX!yB+LvzI?(YvrDw%7O_)0JP%hI#P7Er|'
    b'6G?4HT`hplPI;Q$C|{i>)6(=~8|??0t%UXEKvCB$A^$}6CGcg!Lf$}MDKQ(=Ll<kA?%Oz;I@R1VVs2qicD?PUDY-'
    b'Q5cz`{U^v45yYDV2Sc)ni#(VUV)!rrcuc}~fki!tY7%()mdi!rkpkCMgsfE+)K#!z1Exd7T<J1JDbIYh53CxWsri'
    b'O^`cVg<mvtV>shxa>yhl2=TsrYt=5MRGBwYx#QpFbZFn4FngsB5cC26rLxXu3cCJO4Yn*3SxF3_@*v>;a81N%7vc'
    b'Oii$zPkL6-0$!i#%fHC`U44&jf7wIMlc^FFJ)$mnH1$9u-EZ0g1pH~$Rn=<eVslEvwW53wg=hM%b$C!DH&*U*WlT'
    b'v(gP}HyAws+JokDmSlZv%G;#P})2hWlaas7FsjN17F231e$JP#pvH?>ASf^`|F2My&d$%VX?`zn~m{$~<AXZVfyH'
    b'+_e#LvOi^F-%q#)GK`~*%IIkpBxEC+bC9u&R*GszhGR$h@$s6tqT?C(^g>UdZM&0(YEahMC6DgTwxwCDcfE}W3sc'
    b'qywvC7bF^DSnT{akHhYfI;qYjWKOY>Jr4(&Xn<WcY#(F*&gUJjkKEo9o}ZI+x`J3=3b(@0lT$KU1cJ$0zOTAE#wb'
    b'ks5SMwmTIS6znV6VFK9T!Al6`IF7YplgO-i|%MH56xbsuE7d=HV{6FBPS`N$%@^@j$3*<%<Oo$P8m??foJr@Ii)V'
    b'SR6hbg23sI37e_l_y9L%3GJ#D__$<Nq1<+mFQ&tt$`M{{JkBPRxc<_DeouIkWW(5AieloEH#)I6W1GDMwV$L7uF%'
    b'I2oJM$Pbk1_KYGmkOz7&DLYIC+c@$ng_vN*a$BOv%tIeCTBpR7D}{rYUOa{DzlRD1`Gv(KOT|!-G2TrVd>d>Y(<@'
    b'hh{i`I*&ou^3`~ZrcfeaN;F=<g_9h6WC50>ZUR3DxT^g|70jOwRyBnu70jwB3lTsqSox8BjEXl-=pghxSia|q!1>'
    b'xStZ0Grq&_54anBbzl#LJ}w5zCG<9My4SC+D<zXcux&VIAnEcegfznIyKna%jziK~csrau3+y(a`t=p3&Xh~W2>F'
    b'>s5g&Rsytt<g52Yys-_u)LV{4hY~NEKOuxA4Ws@@l-dFbn*#LTphAue=@}MME6uvat1Q(fw}}DLrzbB^W?6Jqb+p'
    b'@9BIyi1yaJ_XGD1?>b6GnDQGSXep9|Jw<C2$b%^rssk26B#Zm$>A(G!+^Y!ME54#(635_G_#sOrOWQbCMwxT;kmx'
    b'x{wF%rUxllvRx(9?{WY+UG>&3FtGR~J|6egT;&l24o%dVQg(syTJD#PMxH-CDCTP6$!MiqjoU6YcDJh4ZWWJi6<t'
    b'GYa$z{$Q!??djH*P)8W7zqHZnY|<s{h9;iEuS9N|6Jpa0KI*QwYqFuf%V<LM)SZxIxEkPh*~I)s)SGw#pS|SNy(W'
    b'%2_%Q5qni+Ipb~M*`ZGglM#L&ukvMI`o-<~XW6K%5#Y!090-NY7-{b{Ok5jzRH{G-~Ebbs7#_g%j_%#6m&Xv~bp%'
    b'xKJv#>{9uMn>bG0OY5U8myAcuYyWz57*Ez5mu$5a*|3j;e=47s+!uDoE54rYt@vhY#LV;^itPfWLC-h%lUdeKegv'
    b'IjSLE!q3YGj4_T!v8EP1A=oO_Gu!><>yuuHPx^&#*e&IDjg^g6j)S2`5X09^M8qU2S3~)kt!2(w`vJ_#X166o9hA'
    b'JA5SI~}1(b(6zVzuNB;s}e-fBd}0|NQ@X@5bE'
)


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("NATIVE_CASE_REGISTRY_DUPLICATE_KEY")
        value[key] = item
    return value


def _bounded_decompress(raw: bytes) -> bytes:
    if not raw or len(raw) > MAX_COMPRESSED_PAYLOAD_BYTES:
        raise ValueError("NATIVE_CASE_REGISTRY_CAPACITY_EXHAUSTED")
    decoder = zlib.decompressobj()
    output = bytearray()
    offset = 0
    try:
        while offset < len(raw):
            chunk = raw[offset:offset + 64 * 1024]
            offset += len(chunk)
            while chunk:
                remaining = MAX_DECOMPRESSED_PAYLOAD_BYTES - len(output)
                if remaining <= 0:
                    raise ValueError("NATIVE_CASE_REGISTRY_CAPACITY_EXHAUSTED")
                output.extend(decoder.decompress(chunk, remaining + 1))
                if len(output) > MAX_DECOMPRESSED_PAYLOAD_BYTES:
                    raise ValueError("NATIVE_CASE_REGISTRY_CAPACITY_EXHAUSTED")
                chunk = decoder.unconsumed_tail
        remaining = MAX_DECOMPRESSED_PAYLOAD_BYTES - len(output)
        output.extend(decoder.flush(remaining + 1))
    except zlib.error as exc:
        raise ValueError("NATIVE_CASE_REGISTRY_INVALID") from exc
    if len(output) > MAX_DECOMPRESSED_PAYLOAD_BYTES:
        raise ValueError("NATIVE_CASE_REGISTRY_CAPACITY_EXHAUSTED")
    if not decoder.eof or decoder.unused_data:
        raise ValueError("NATIVE_CASE_REGISTRY_INVALID")
    return bytes(output)


def installed_case_inputs() -> dict[str, dict[str, Any]]:
    if not _PAYLOAD_B85 or len(_PAYLOAD_B85) > MAX_ENCODED_PAYLOAD_BYTES:
        raise ValueError("NATIVE_CASE_REGISTRY_CAPACITY_EXHAUSTED")
    try:
        compressed = base64.b85decode(_PAYLOAD_B85)
        raw = _bounded_decompress(compressed)
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    except (binascii.Error, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("NATIVE_CASE_REGISTRY_INVALID") from exc
    if (
        type(value) is not dict
        or len(value) != CASE_REGISTRY_ENTRY_COUNT
        or core_obligation_union.bytes_digest(raw) != CASE_REGISTRY_DIGEST
        or json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8") != raw
        or not all(
            type(identifier) is str
            and bool(identifier)
            and type(item) is dict
            and set(item) == {"builder_adapter", "checking_mechanism", "evidence_base64", "negative_adapter", "policy", "request", "unknown_adapter"}
            and type(item["checking_mechanism"]) is str
            and bool(item["checking_mechanism"])
            and type(item["request"]) is dict
            and type(item["policy"]) is dict
            and type(item["evidence_base64"]) is str
            and type(item["builder_adapter"]) is str
            and bool(item["builder_adapter"])
            and type(item["negative_adapter"]) is str
            and bool(item["negative_adapter"])
            and type(item["unknown_adapter"]) is str
            and bool(item["unknown_adapter"])
            for identifier, item in value.items()
        )
    ):
        raise ValueError("NATIVE_CASE_REGISTRY_INVALID")
    return value


__all__ = [
    "CASE_REGISTRY_DIGEST", "CASE_REGISTRY_ENTRY_COUNT",
    "CASE_REGISTRY_SCHEMA", "MAX_COMPRESSED_PAYLOAD_BYTES",
    "MAX_DECOMPRESSED_PAYLOAD_BYTES", "MAX_ENCODED_PAYLOAD_BYTES",
    "installed_case_inputs",
]
