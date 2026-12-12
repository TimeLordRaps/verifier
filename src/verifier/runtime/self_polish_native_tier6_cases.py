"""Source-bound installed Tier-6 specimens for native replay.

This generated module only decodes reviewed inputs. It does not register them
or claim Tier-6 conformance by itself.
"""
from __future__ import annotations

import base64
import binascii
import json
import zlib
from typing import Any

from verifier.runtime import core_obligation_union


CASE_REGISTRY_SCHEMA = "verifier-self-polish-native-tier6-case-registry-1"
CASE_REGISTRY_ENTRY_COUNT = 26
CASE_REGISTRY_DIGEST = "sha256:f8f3b49abf4cc747b6df18b2143cf39977ea37859734d413e0b8d3320710f878"
MAX_ENCODED_PAYLOAD_BYTES = 16384
MAX_COMPRESSED_PAYLOAD_BYTES = 16384
MAX_DECOMPRESSED_PAYLOAD_BYTES = 262144
_PAYLOAD_B85 = (
    b'c-rmVTT>gy)&}7J!gZYL^FdYn!eD`6+Yp2hhg~VEk48oUwh%ZZmH+;&83{}x<x@zp3oc%l5yOns)4jS^kJL{|`fc'
    b's~Mt`r@X>Z?|AMIM_x3zdX9OW`O3prd*%Ve#yw!U|``=R^ctUK8L(B0kWo~@tsy9aAOtfljkE{2z1&c-F3hs)v3n'
    b'C^X7Cc`=`lOOZdI1DdueoR-F(@99vn;)+y!@H2~&)Ub`{5UD?#@QctpQSRHQVA(c3!S6f4Rg6n<t&DqVicXA-0$3'
    b'-jIT#0viIxu*Xu}sPr{MD*#3Go+&|ns?DOs6r;W$^)Nr&v+#Bwk)An5&Zr^N={kPNOo%1+uA8)rWcSh+W{fNPB-r'
    b'8j0$lo^QZjaA-Jlee79<dv`&s}WF`Z$=L9I4^n=w|q^eSF*;Uq3HLzucWP=eoQZo{mQ<e;nMO9&DTKi_H&%u0Pnm'
    b'<o?q~dYl;Do^G`JKlTpw;r8&`Fp8c3o*wP8V=-#madMPL@p8XyN7@?PpHTbK{kEaD(*Be7{HI4+v~?SwpQo`NCHZ'
    b'+)udU7dI3E0(?sqahei}t@6zP0N_Yd1UxgLBQrmamKxBPii7b<rgj?Y;>-Wko}m^b^Q{b8lH{UN@Coeu{aZ48HDJ'
    b'ouV7{dL=x@#g)B__A1ExiU5f`|Qi&c`gQf&Hg3**tGj=*jUn!<KB7R>ds<A{djWFwqMYFuIZd3>iZ@JPyYTJahTU'
    b'*v3`Dezl}X>_sjKB8gJg7e*E0F`Jq3Xx;<<k)4AI|Y{wdny<uD5U&9e=@0Y}Ax;>&Xv$6B-<al%w#pcDVou}93V~'
    b'?ltVH1yyK3~#L%zy582Q=<RN4<k({k3}+w|;5jdY!49CFATqieE;}_R)O%Z`9>OpZ)T=M>%*fINe+v@4fXwx4W!Q'
    b'FHVko=ZkTht~y_Lf6!ZBJkMZnFkIH=CdP~7X4M#=96efcj-$WI-P7aKzslX|Da|L;N0+lcpVx0=*6&n@uT4%+yyx'
    b'5PewvT?sJ;JX?>ZhG{*C!&Ublrh=Y##h`u5T~%boMI_2n<>%&AQ~zdjwOOJX*PTLZeUrZT73aoqMR%^@cXWAmW9d'
    b'C=R;>xUPI%f`ah$??ub7Mo35p50eZ%U*Wg{>7kwc)x6He4j&~KZl*u`Sj)?|Gaq4&B5;ep<3F`e8kV=KNyb>WiFm'
    b';wBH*nz4l#|<Mq+fYu|Wu(ezn3?&(?oKKZ-7w(z^tt-;Og*nE5SJg|K<Sl>Jx?)ZA}3mtnL4?Dds<z{zuc(im*dU'
    b'EcibLcLMa(h09&bFI5G>!euJa7K)JoTg=3w7M>v)*QZ={0WN{$+JL-f6B$O&w?)?Ox4dM>)}Kx3QaVxBHh~r<PpT'
    b'2cn6`d=4JvCiiA@#nT*Vjy?H%HfK=XuH)=_H{V`;t?M89Ztw8h!no?QoqsoT`m%ZB;qQMicmK41alN^}<l5EedG9'
    b'aA@m&`BFUIla*SzKLXR)4dw=sN}W7}BF%iI4ObErS2xnl7-+h}KVpAB{nH}{v-@19~Y3die9p93_{%T7P$^S1q?K'
    b'mOg0V>$R|b$wE&KgaU$!hc?R{coPnZXG^<t{d(A)bB3Nt%q#1yKH>4&taCtVm9vEcFwN-v+>?spWCtC<U$jZhw|n'
    b'*@I5AUjPl_=9GzaD9?#~4r+=@G+3rq%G57n2-OUfn<F)&Z=A6+#80Ygc7tVEfaL6~8#Vl`)rvK#HNAub4vh(!Wbh'
    b'E$g`OszWF3@Y9f6%6RnTzK-yx83Ni*wN!8{Ph|=FWC*{5X64^YHv@^%&?K>>rNy7IXY`^YCJ{b#O@ezpQ_rjI-zG'
    b'&y%w0ylvi#-79*Ib$%>QN9l6+Ittaq^2zHI{+0UpzPT2BI$pmI$EWmK_F{S>&POL=`s=5ofe1&vCPt%A{qC^t|Lb'
    b'4$!uhg%3De<SdGbR3^ZQSmd%e$3U&{Bo>)X2@=<e57qhY#l7XYqqFZ0b>=Rd!#g*+ZkrzM|V#hWsrSN6^BwMhw?%'
    b'KQ0;@5d)sqtYCseeJ`~hMCUS9`0NWFLSe4aCMo7)8W-+bHD$rUEfZwuWp)G_`}Pa>yoBa-hbB8q|mGV=`f7wKrU$'
    b'%Xve!rxf_;mYd=%zby!CE>@tiCmEV^9`wuTv&#U;As?qHEpH%jH@h?~7>oN&VU;S??{80Lf)%QBwkFLW1D83Jc|N'
    b'e7R{8^dTXPD=;$-|p8qLbva_F--P=R@;p&p(OjLy7d@^2>A*&M5gW&nCBz4IGDGo~~A%#rtV<$Vul6b9DS+S?nwi'
    b'zm%IP)$-;%2yHqg$ZEMwtY|NN;4wR4gAv8C97GL;mk?Rzt~sW;&CW`hw9Z-xTRmTUT6i1b$7Q#4JDE__-pv~IW4#'
    b'@XC}!zulHbika62hK^0wKtu56M%r0LaUR?@sve|QrAHdqTi@WW%jbsqcehqYz^G(Aq&aw?Jr&)Q8oFXM353>xb3C'
    b'v|=IP}lhi;Jeuh;Jeve^scGnbaHz$r9pKyZR>DTMsyacLmgfYr{zhD-ZkeRj>~0JuW!TY`FS%o9=rNys>h`K_qOe'
    b'Y-)Ml0nu4f03thvcGdfz6S#iY~<AgFcu%Jw3v3Q}9r_KtsC>yI)EMzOW)rHCIC|;}`-4yNNWwU_US^K`Y`eZS4Qt'
    b'J0JdZ&Y-ONT5nR#ik5f-yRS6wY~`Ysp^8Y*i_AI<0l}R5k0JFqUp}Q}Ad=!~LddSvw}L#?&osex0@Bd7f#UHUDPg'
    b'_WQc(Y|tuBCt+%Ka5i>mFI8{8=P!zx=g87hsF7u|<Q%_0X52#TBXeBS!<<#ta~~o#T<9Wv^(wHGoV3M9R&}!@hAa'
    b'Z3`_*8b&CI*+x!h*<Jot}Sw}ta@W4tU;OCue(RaXkFjy_cHt6_>-S$VA`GG8@g+UH35YN#2727?l*DS2}B80$Y5Z'
    b'#)m23&E=lm9wa7rJfVC<*igau}Gm*F3}ccyefvqk#$CBtxPaAto?)BnGf<dd2Z;Tl)vf!d-yC~^lLQyGV9>kLvJ7'
    b'F#LjGTXp)ig>t-6p*R)SCVcs$SPPjgo9meSYX_M@?mlu~;-!7j#>v+F@(B17nKILfc^nQ!>blO|61K0uV0CoU7fE'
    b'~aNU<a@R*a7SSb^tqo9l#D?2e1R!0qg*F06RRB9Ud1~!49j~!6eI+<KBy4Xt-07C>^6ssZ?H6V#*up9cBxaTtjpz'
    b'>ZEA11Qk*-evuuT;J+F>1g$Bvla_*)#4M){b3#YQqBo*xN=QLR9vF|DDVwZU$r(?>ETx!CdNb_sh3@&H?9kiz*lB'
    b'Kn4nPN>1JD8J0CWI403Co1KnI`$&;jTGbO1U49e@r%2cQGc0qF2dba+@>g*mJ;2ce~6yvQU|5YZ-IWX+K&n>`&$I'
    b'@w%GFqAyBS*mLQqIpk5(J@FmwrCC%`&T0ek)={5dKanI#a3yVmdxbLb<WzE8hA?HH_D)yj74cW6|dPbpG?yB&5*+'
    b'+oxh|wtkcHFPJ0V;fH}Y%U=A<`m;=lK<^XemIlvrX4loCp1Iz*D0CRvjz#L!>Fo)-v!}rBipu<XZsMaeNtrAJ9CJ'
    b'Ne#oU(JWctd?*f{i*biVLTn;K6gxg*S=z3+e#2fDUc&Urimnib;zos*GHFdTtPOb<CC;vZ9oizNEmc@y6>Sa+Jy_'
    b'?=#H|+65!UoB4dDNS*ky?6BAG&=1G~<N$I2Ie;8M4j>1R1IPj70CE61fE+*$AP0~G$N}U4asWAi9G*!Id-!CfzXu'
    b'LlP&2*O(xxD7pv0h@a9T<&MRnE)ElO}oa+8yz2e|4jMMqX{5*=OqWF-pyt8s%eTqmKlOjTIwJ?AXvx{6W+rFwBW6'
    b'`Cgm<3h>ObT*@g(SP53--AnUha0Y5^i!2K_C9^;ZuGYY-Ol$-&;#fJ^Z<GQJ%AoS51<Fo1Ly(t0D1sDfF3{(pa;+'
    b'c=mGQqdH_8<j~@QC!U};{B@i()U#(}H8(WN*%+sGN3$H|$O^bPCG20S!t;Vy!b;;2L!>Kz=a$!LrzW2bZK}6Iwcx'
    b'NoLL2;RaDTc}_mgi6cMJOki9gj}2oM>dJr0B$y`k^}Ei;!;xA|CSQuDqm2e0bk~-)U}O5HJWB1PlTO0fT@+z#w1{'
    b'FbEg~3<3rLgMdN6AYc$M2p9wm0tWFsgLqt9g+8o&|AW&}Qah7VbVsgJD#A#Um95kj+>0D?vL>=xBj?`MlvxOzJ7#'
    b'r?YEd7W*uR=P$P}YDRY*&<ja+i7x=zj4O6yuI<#Nm_1Z`wCw&<dG%DzO(`mAVX$oj3gLk`pMlH$<a9dzgi-T-faH'
    b'^3X<4e$nd1H1v=0B?Xdz#HHV@CJATyaC<-Z-6(z8{iGk^M;3|RdB;9Zt#-HV3o}^ajC8LF=U-=WZc;jxRQ=prK9n'
    b'R`h_~lYg47-%x6_<a%q7ZDD<zU4LK?&r3*3IAgEQkq#P@?N~@@ok;XDlM|Fw93m;sRl>JF7dW;pWnzy12<?`-Dv0'
    b'*@aI_)jM0pI{|05|{~01f~LfCIn*-~ey{H~<^~4gd#$1Hb{`0B`^}034nP4v&kgAcs}tASoLPwLNlQw30FEBy{pt'
    b'@g^dX(YBF6X~$BfL^0KHrYI)S_>i=Ui{#J*|JBfe<;=75i8|3yPTOoN^IEe~m0*VZShBV}N~g5(k<K3iW5#-BYqE'
    b'65H-ip$bkCP$hppcGpFVclTd)Jz0qg*F06Tykzz$#sumjiu>;QHEJAfU)4qykc1K0uV0CoU7JdYi|FRp?eR=?As='
    b'*W_dHWpSXB$>xjxu!>DBV6;f%-%3g$0GGm(n@QuU6UBvI2FnQJG8-nHFl^nGUsbZOsOCY%?d7BpNkg3sT8P(Qxv%'
    b'fmX(QF2ooG<S|!UF4T!h%)zV)k;rjd~+2P~+-iM?2y>91W1NZ=Z06qX8fDgb2-~;dh_yBwWJ^&wp55NcD1MmU(0D'
    b'J&G03U!4&%=j5tgpf!R{4XC)HtD(^e$EA=>FQM#OX1t0f|(Cr#?}P$0U6g)uv>k6Rd_{ja6d7A0FcWY6PKbHPL%b'
    b'_gB=JJZCydl1^7{B-gTX!9z%ejwq^#2|@;8WHi*rT$=P&2;w|U@;90QURWV^y9WoI`EM8m3<3rLgMdN6AYc$M2p9'
    b'wm0tNwtfI+|@U=T0}7z7Lg1_6VBK|I?a9+y`^5G%i1I;0o`S1RT}X;3(?MsQ(dD6aXurRH4&qU5TgOt#4g>ZGhoP'
    b'!t*IY+gnXP556;AdHNZvc_A-il84>qYYM2-%+m?%QNH5JKhkBvb0as<eP8J7S*{J_*)W)%W`w`q5yID`TcIEy#+o'
    b'1AAk?Q2jBzn0r&uX06qX8fDgb2-~;dh_yBwWJ^&wp55NcD!!z;Wad8#&u!<gdR@T&%StzmC#A6Z4SM4ZW3JrVb1m'
    b'%P@g`!2-QM}5&XigcU6Hl@IYUV%DLlgX0g9oYTT3)SFTqPw_l-?NOqEcCeT%{D6ay^HbN|J$EE`t-C%bZFP6bkod'
    b';Nh0ac~N#a`KjCMw6|afumjiu>;QHEJAfU)4qykc1K0uV0CoU7fE~aNU<a@R*a7SSc6cT`JT9(+9agbJHC{;VtBI'
    b'-lOabRMR4)okUPj4;@R4$%IN`HkNqAqAr7oh_CFQwxi|o(@|MlMQkdrXcrpj5S9u(D8r9Gn^f^%wSWPy2QDf^?~('
    b'#7PXbyWvV%@_3zvBUj!J0ZLnJ2YGU?fyyUVFUO8d;mTGAAk?Q2jBzn0r&uX06qX8fDgb2-~;dh_yBwWJ^&wp56{D'
    b'gKdi69A6EGT3rR|rQqa}ZQeuM)tjg+3PKJ3-jZIucnHl9z461q)BctpvQfCU=f<HXO|J4YBGPt<tO|^w(o0DojSx'
    b'H50lv6%Ar*twYi$r6L#gvQjh1Dueszq`d18;>OhV5i9y?;rC_`LU_`>E63!XMxd@CWz<`~m&|e}F&0AK(x02lxa0'
    b'0sa7gfIq+=;1BQz_yhdmdH(QyaTWNm^6MT7l`V6YEDIH5vjk58G0`|%l&(%k8ARby)#hywCNj;lEYuAqam8v`z=t'
    b';YuO|<hiWG|aNHIyZPqAtzm2o9TOB<Bk!4_KslSb%VEAzI-qAJZFoN4)1<Y9c3%jhN9VQ+n>yV38=egPf;4}b^21'
    b'K<Jh0C)gA03HAjfCs<>-~sRecmO;A9sm!32fzd1;d$`zWOWttu<~sWsszK6R*n~^vu(Z;A-R;S^O-uPL~mS8vL>M'
    b'lXM%}b6ARo>@Rc@UQ66T|e>HkwzBrLgNj%5sRH5oq{xZj<w%p`Yn))khFrz}VPC5scg$RtQAg$MLg&t=2c~N^f+U'
    b'@o_?JeX1@&I{&JU|{G50D4Q1LOhn0C|8sKpr3ukO#;E<N@*kd4N1X9-b)=kBh5-hn4UUDf-^HBC<?T3oUXgRvVdW'
    b'Fx*MSoM~E2eIaagN>a{fVT(11>C%2W(VyU<3I40OL(IZQ&zYCf=9uW8($2-E2YC&`OJjZTDq5!*^>vD-`kY))nFU'
    b'?)oB6P%t8bSt`+X0+?nZa}r+#Pt8}tBr06l;nKo6h?&;#fJ^Z<GQJ%AoS51<Fo1Ly(t0D1sDfF3{(&!dN@%d5bLR'
    b'rtVTb-Hk&Q&uHZW~!ByWeSF+@oz*jtO)Ooi^@9Td5wmGFQVlXDa*qGKFq`aYWz?%*H$}fHFG9Po}8vW=G3W-aUVI'
    b'2v1DyYR&nZfM?0)AmCojZOEgQo6@H*8qztcL^nDM#y-(dva|3z+J%AoS51<Fo1Ly(t0D1sDfF3{(pa;+c=mGQqdH'
    b'_9u9zYMEhiB5m!`dp`VU;_?!nkytJ4VS-0;eQ#wpJ6f4khbiqGv8~;ax0MRxX(}Rz+c=6ftME=nfS7*F%TqQ<G>U'
    b'Nu8*YO)u9JXuR+wnh#f!Qq^db_rfclV$=IFNg8dI$!K+SZw4KjgnmJBIN1K&p&xhyyaC<-Z-6(z8{iG_26zL!0p0'
    b'*_fH%M!;0^Ewcmuov-T-faH$2Z99+p<Y4J)}pTIr$?G1R1L<{?WSWa7f`AVP}Xs%%TJnxaA(!(!wm%fKRMwQ8Xkx'
    b'Pe0dYTCe~k4A-@lNOaRNm=c@2_=PSm9<4=)l@!OQM8DfI^TpExyV{a8GU&x+Hf-*zbH2R^nRn;X>S1z00)2rzyaU'
    b'@Z~!;}8~_dg2Y>^>0pI{|05|{~01f~LfCIn*;P6avcwAfsIjkZF?-=vmXKiKXEDLYEuGwi`V)Ic%G%ihXne%1=-$'
    b'fq1^@&O4Y_e86ofpZW3I6MSt%InIEF_kxrY2Z#G!rJ4D5CKuB%_oFE?Hh>V#Yh~=r;|nnw2T3E&gqw!*xh6`W}b='
    b'_UCS=xdA!=9e@r%2cQGc0q6j906G92fDS+hpaakW=m2y8IshGj4nPN>!}HMLacvdmu*w`%p+pc;(M!ANjPfOOrE8'
    b')v6fRxxEEgUEXN5b%g;3TDk(BThmEZ(lG>0bkuSO1)389M?N@qGtHcC*HOQr<Zl<4$B<4kK4W0h4q8<b@ttHhYMu'
    b'DZhC3OO{?@S@_d_wVj*r@e(az#L!>Fb9|e%mL;AbAUO(9AFMG2bcrQ0p<X6fH}Y%U=A<`n8P#8;c;;l=&%YMEMty'
    b'wDP{8o%C-g{1Cy$jsFM^@uo5X2!RnArF4aU`d^OTqYm}wDDU0aP1pn34K^N(45h^Rj1GTEgz%viRTiy^!qTv;?P+'
    b'D7^EE7>Gt(eNp3&)%k{>`Yv)dl6%OR_`n{q}CBy#+gf9l#D?2e1R!0qg*F06Tykzz$#sumjiu>;QHEJAfU)4qykc'
    b'!!z08ad8#wu!<d$3sxE#vWdJZUu-nWc;l4`#RTngjmjjcgfu>~k}2GdbCwg=vPKsd*`W#ktFePJ*#%~FQMFd9qe{'
    b'ZD8l172Yb|}P(g@FljY_Jvb1Mxc=1NgC;G%vr>@W$#7iEV*x3|5y-R*TAHh>Sn2jBzn0r&uX06qX8fDgb2-~;dh_'
    b'yBwWJ^&wp55NcD1MmU(@H~9@!}==xVU<7V#Ir83q-NbdmmG~1%Eeqm4OUSGROek|0a{Dzt*@p!o~2>Z)1%t(|Ir^'
    b'F;{SS|x1=j|Q{h%P#dvg*x=!g*88eJY>T6j`NHnS}4YlNw$Uc}5w4wGp*|z9S5X8fSUQQu?|3A|KMz{'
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
