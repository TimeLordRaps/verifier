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
CASE_REGISTRY_DIGEST = "sha256:bf51dec87d6a8c22d2cb205c06f17e8461f5f295ceb6f531813cb0351acb355a"
MAX_ENCODED_PAYLOAD_BYTES = 16384
MAX_COMPRESSED_PAYLOAD_BYTES = 16384
MAX_DECOMPRESSED_PAYLOAD_BYTES = 262144
_PAYLOAD_B85 = (
    b'c-rmVSx;Nn+6VCO!gW)vd9ZXY0x<+m0>v0J993wI!NCTOF{HHWcYmL~Z3wO1*QMeJF8)z4n?0=IS;My1Pqu$sd%w'
    b'}&>vh`4cjiaC*7<EM-VR5(OwK|M*V8gt>#VKs9qxYUemLt6wm)=tH@au*C;jfh+7D~#yrhfa<(IQ@N$25mcr&K6@'
    b'5*FYhh_3(z8Z(&<;{=j>T)^>X?pYH^<;P#(*0R`-OZ1a(r%pnarap&lPRT;!n9Bx<!+eEWh!Se+!UiIgL1!fcQU>'
    b'noygv=+h4CE{XGds`eOU*)o}lC_pr~mho3ec&#B>Pf4Dc?Ij8NrG~B+~9{X>n$2;e7++J_DFLy@iBmIcMZQj~s;m'
    b'F@M>28nDc|6*@-5#+UI_EAnX?+|_Pma`ZZ*((!*gigPj<27WqhIb$n!GM=hNt6^${z>!rw7|+`(pFMpz9B|FS-Bp'
    b'k**V?+tZD9|Hs~;KHMID8%DA7-_xUAb}UA1Jx-4DC|>Tj^+;QT`xB~Py5BZbSK5El=6`ymMO(J<`FR@aQIel$<=W'
    b'c3kK@6w>3%2E_0uSNqe%H3-9K#a<a+RJn6@@`-16s5St#9cI6i0jcxN<=W8UnK_J@_~_J{Zmc0L?zv@slp@!)IT^'
    b'w(`&#+&yi;>%)r<;vI`?6WV6`CJV4n*B@Kv8nghu(6~a$G!8s)t$wL+VSL|t-qjit|`wEwS5zVCx8EqILynjSU$h'
    b'J-Nv4^`{nv5jW=&kKYniO{Lr3F*&eo!Detxo+rCD9Z`hXi*Kowz^O6`%w@1`xHg>+99FK0I*u0q4^YprW?C~@{Y~'
    b'r!e=S$j&`Op3Cfco9&sCTfey>{>7)-O$5uQR2yq@UeK@yn>$KALa;jk0{`vtK^<Xbc_<PB$0(dvATv?JjH6i<9Ht'
    b'`C{CrtMcpa4|?m1`3&|3!)0}DV!YUIR`mfIqen~fIQpxxdwP8OS7Ud2O7jV|(dDeo=jGd&wL6vJYcnP&-t+BtKg~'
    b'yc)SiFYyN*YPe`CIxmu;cU`CxyrzP+@}a_2m4eff(rbE?zMuTT5wl9-L+)_~5{l;-q0j@x#nIpk!aZyt0v4|<z<{'
    b'qW*&Szow1Io`R*Vza5sv)k%v+RO6oUkv((_sjam_c`?WbJ#iMr#BDz=fylX2fO=+YH2<55kHUrpg%sOxtP~zzc*N'
    b'V@4G6;>!YRjzVYayX|r(L)3f${@^^c0;diH7gPYm0`S$90VEbsWzIiy@@%7*rI`-Hfc6wbJo88gj(b75TN#0B6&|'
    b'Mbg_IwVVZ8vjh8vC31xcR&D)RS^7lySGudYk>F_qciemzC{!r@1FJWuShvdo_z4jfrNvjoo~^-M{ocwdB4&5KTPh'
    b'bMPoPV{bNBJRKv=u_u4e<_s#^b)4Pr=G&|9b^Sx%?Hztw=vRHV^Y3O(Up8+%{QVE+?w|HAt~d9W+`IZb@BKwTzRN'
    b'=YML*vBnz#J@EY|bwHii##Y#WPtdi#H44)w=0S1dkf8|`fFv%${c=Kiws-BT<^;dp)NbAaY~+3Cl8-qwHg$G_WtE'
    b'C>IrtWV1H=U5(I_|Hr4|IPE+t;6Tfb)%i1`rXC3^^lErm-UbKIn0t+%=&#>&)L0y*58}^bKBROvCzciA-(w+_#P8'
    b'FM&sc=9GzaD9?#~4r+=@G+3rq%aqRaGyPF@D$7}Z+%{ilg(9h>-F64E1aL6~8#Vl`)rvK#LNAub4vV8h%y4hd$eC'
    b'V=w7w9$5Kd93@&BeS9FE)4nA}{J=quc-0+}X~JA7`(B9-e=#?gPDp{ln4T;ut^OJiHif9URj5U)DZP`q}fx&y%z%'
    b'-*()K-79*Ib$%>QN9l6+Ittaq^2zHI{*~JJzPT5CI$pmI$EWmK_F{S>&POL=`s=5ofe1&vCPt%A{qC^t|Lb4$!uh'
    b'g%3De<SdGbR3^ZQSmd%e$3U&{Bo>)X2@==AHW(J<Y&3jkNQm-%L`^Pk_=LLLvN(~{4w;!T;*EBj{m+N6X`>HYk}_'
    b'v4eRQE86RzV`C7VW#}r!<~!aWo{M=t}gR%I=s4U&il{W_3h;P>ZW;xKfJuTE@?{X{bwyr3ccE&4#S8J<dQ~#cD$R'
    b'EyJ7jZ_A{kkhh>z{F2lG``fbX;|L{WPyoz6`7|ovlNnyVy|8gb1E|bu-)&Hiz52?Rcd9TC$=qmh=;`@;J?>{%mpO'
    b'txehIw9^JiJLG$|Rq)m$l`ecg?3Q|0JdlDbmH|m+2&&(cr&4o7_HDa2$Slx>|J>@2AZnC!I6Q(ea06v9mn<Qf{VH'
    b'%A4~bwCQ9|Q-!dmYFC-$!WA8Z^(h-Gr1z=1%!_AM+8`@SqGW5LRx)tKw5)aQY2s~!AD7+I?PNkxdpE1pkM(vmqL`'
    b'(tNq#pE!R@5{$lGeqnz9-6Ax*C)vy|qI`ooj>x4~Lyfgc{*t@GG!Kddz!plNZsms66|dDd>yc^QYZrqfW1KPl_Gh'
    b'qBIB0N>440N>5#qIXRhr<2>8DRru=X<LSyGNN3l40U)poR%jwde`JX9GA<cT;GP%^Yf-}JT~>uRE|mc?`_)(zflJ'
    b'nH3?C17Mg}hXLPhCv*L;~#tCI?U_qJ6V(~&HpPdM`C>yI)EMzOW)rHCIC|<1X-4yNNWwU_US^K`Y`eZS4QtI~{z0'
    b'<)^e~?ASs*0#WFh)5@;hg8Wmh6?xR+U28X|1cLqFL{RvGkamghxZ_?l(=%+CF(Tre<l!*IC=2=Oc}?=HIN}eqUFe'
    b'by~$K6Q*VdXMKnEQt{?{{vw(A7+IPMRkBQ$<njCCh+Bw#WR7dP%vohU_aRcng)YKZuL4WSNn3nmRX00g$RaR0uLk'
    b'REX5M`t%k9XX2mkTzwvb;8URjm6G?9j1Nr5{nWmeK!CwMU2B;9Pe>a+Jj$`oBQM3d6Y(!gy}o?Jb~`p?N5&jaT|@'
    b'G3*)EUH?m<pgbcD-};HQYe*6v=s_h#ZW)8&IqlQ38sd%e=v6DoxB}9H*_hD-}L`oK8qLq8V$e98hCc;?c<!-nN1G'
    b'OV5ISNGY#Ww+9#MW@0folT%XGhWAy*D8SJ;07nfJxE}uN>c)xzo-R(a<<!DZNzeRgG?IYL$>;QHEJAfU)4qykc1K'
    b'0uV0CoU7fE~aNU<a@R*a7SSb^tqo9iGV!kBh5dhgIxgl4Z(q??o^&Y3ln*$7oY3l^2zm@`hT6*+MDT5M7EoDcUSS'
    b'g;b1RWQQjBuf`5RYaVmbQt*<P<<wwK=;&DVMl@9kDd@-p<B>CEll3Y&<Efja6q8ABh8@1pnJ>x?y^W8Z<^kvcbO1'
    b'U49e@r%2cQGc0q6j906G92fDS+hpaakW=m2y8IshGj4$nk~hqYCh!zyzSS}MkiOfm%#ZSqCd9GSA&)1jo3&7}lWf'
    b'~3t-T>}u!dm@^_Bk9<pIZ*6hjT}UlN}1?gq*51KrKO?EOwL^AtevTWr{sO344TPUlrE9+njQ10$@$HY!z7)*q&Te'
    b'8#>Y<k2y=irz#L!>Fb9|e%mL;AbAUO(9AFMG2bcrQ0p<X6fH}Y%U=A>c=b6Lz#Z{ogN_42!D;KR2Nvb9a+KHU9bF'
    b'z3tZDE3qIxvb0jSj(s=bj61673h%0Bivr+Tg#MI(QY67Ex3gx%TwjAn59tEj47tW0szBWY&1&brCsAWt8_>R;yhw'
    b'QoNbZSBlh#FUt;l{SN(r96$~r2ap5E0ptL306BmhKn@@WkORm8<N$I2Ie;8M4j>1R1IXc-<gkZNR{DG3paoUaYb|'
    b'XG)bYLa!Um_M)KXMujnJY5rzAHyIl91AZz(#ma+B!j;wLLn=wFQ+l;JuFrDdwZQtLTqIoDN`BAl?r<y2^%5R3~YO'
    b'ViklDn|c(^L-C4y&Z12deKi++SvQ_sk_nN9&|h3H$e}e2haoP0rUWR06l;nKo6h?&;#fJ^Z<GQJ%AoS51<Fo1Ly('
    b't@H~3>(+VpDVwFI|%zU+;ac*oeUNTRAvMjt3SvEE1k;QCF(6t)R0@o!+6AY*3Fv*1lf%x76uLcoO*WjJ8%m&3}3Z'
    b'|G6S+P8a5-37Bx$Jm!iseK-OC?n)7al`(!WSXm3Pe1No4fLo9`WIQ|9z)<fI+|@U=T0}7z7Lg1_6VBLBJqj5HJWB'
    b'1PlTO0fT@+z#w1{FbEjL^9<r~Z58^k^8F7^M@jWePSJ^6r&NTICM#R1DYzFo<U|93)fzeXwx-NN;M_5*Q&fxk(8T'
    b'`L+<{Jy-c%til{Rw8spvX2Un{L^v0CStRS4QhO0(#qc*?%S$Z}TPrmWwJJLE78FDVY)-9d+b;0^Ewcmuov-T-faH'
    b'^3X<4e$nd1H1v=0B?Xdz#HHV@CJATyaC?uJa2edS_L<(;s!673|84(6PMa*A4As3M#h~j)bpidR_SQGqIRK1^4e6'
    b'XIP+PRnp|4o1`7SFX+w_6N$En2HVCSfE-A-KwbCl;WTdgo(@|Zb@WKZdr4c335SPvhSIt||hH`oLqS!E?J)QOu-~'
    b'ey{H~<^~4gd#$1Hb{`0B`^}02}}g00)2rzyaU@Z~!;}8~_f_1c%4PRgl9fa**1~LUoVa7wYXX>LhgXR`Dhxk<qr1'
    b'L21WQWjUB?I8zjpXnaUo#YJ*xg8yphz;fo<`9zKAYA80-HC}60suIj_A4}GjN9mL{KH927V9Zz=_cd8M@y(#a9i9'
    b'1-?6B2)|I^1#`v`UbJAfU)4qykc1K0uV0CoU7fE~aNU<a@R*a7SSb^tqo9l#D?hv%`w_r+DP!|HcB&^TbpMjH#O6'
    b'q3wishm1K%SO27Yni=aoQ_3mp`?}8UOSm6D8{K!7TBQ;{;RP=m617LLt;t=VQ5xx(fVAp2u`IyEu5mrMX;<)%tDy'
    b'pIMXUw&ZtAYov)VuG6~n`FUbxc-}gQoz3+894;#P--~;dh_yBwWJ^&wp55NcD1MmU(0DJ&G03U!4zz5(1@B#P$e0'
    b'Ux{{9%0+{;<j)Y^2HwrKESMGDqiY)9?UOtO1Esf~Pi7jK?H>7S*O?q7$r!V2xE`!5<#t|7rxGYBkY&&3#eSm^^20'
    b'Ym!b^ZX~DC%qf$Q3LR0#OA~|)!pLZ-jj2rOtq{a{nB;FX0lct6>~;?hI`iK!2p9wm0tNwtfI+|@U=T0}7z7Lg1_6'
    b'VBLBJqj5HJWB1PlTO0fTt9K|C(6f*@9Yw{%D`2(DDjp@vd8uSRfTWGJrryrt${12h_{iZa>eoe$JVS(l(FGSb<+j'
    b'3AouznVZ883he=ZyhUweprn*SV3(^ty(P4j5F_eLoCYDK2eizzBOA^=VIV*NgyuE&CQDf#Np@nyPftC_yBwWJ^&w'
    b'p55NcD1MmU(0DJ&G03U!4zz5(1@B#P$d;mTGAAk?f#D~YlRnWsKdf-{nm`It05{ped7NI<ikrHIF)jKCx=F$|3R%'
    b'E$&m3`4X)3u4G*nTzhpXi|p{;R=*RCF(|)+w%%qHCo$M!2X{79m$Dg$|<T5K~DqP|anaytvG%6hWbIZw4N2DV-N('
    b'hm)VWy-xcGb^tqo9l#D?2e1R!0qg*F06Tykzz$#sumjiu>;QHEJAfU)4q%68vcu!zD%fEaJ5=L^)V`XSs?QW~ZbS'
    b'8=u;gWwOb8#j&BY0y1&s>tYqHct6uYE6*KUy=n&7|Q`yFx;CfZavqcpRqt}0EVI#t0rRWq`{r~o|XD7bVn`Dk6$K'
    b'~wcbeM9VUf89<9FUAhdR)4#H(s|ebJ^&wp55NcD1MmU(0DJ&G03U!4zz5(1@B#P$d;mTGAAk?Q2jIi=@Zk^ZtMG?'
    b'a{=h<#lBE=MHMNx3AOowi`jV4jo>OHL7g1(rxs5?pZ(^i@B8}9U!nWWK5AlCBf(Seo7rm*ruxxWu%_l3VsEu;UC+'
    b'Cz-CS{SRkFl6?F}|=`rAf8W%n<5ZA&6l+8BFhAQXxL?edvDbw2$xy_yha_{s4b~KfoX05AX;01N;I00Dpi#z#rfb'
    b'@CWz<`~m&|e|Vlhd|zAzKCJw@heBz~oF&Ub#n>#tQ$S2K&K9Ms(@_RdxKy=y8-$5W^DGNBgGn?nYFWUCHu$e654!'
    b'3q6t$6Jl1iT<jd!VxD=}Kya6VA3wgx7R(79ITZH+}$nm;&=^S2@o<EvaoFUbyj>pR_zerNUz@BnxKJOCa54}b^21'
    b'K<Jh0C)gA03HAjfCs<>-~sRecmO;A9sm!|gNG-ptB{A4Z+lQB7@o9pyf~e0^PLFErDUDY)G#G_<7$#M2~{`~Oyrt'
    b'a;D&;)v<ZvyFpK`H(F60viDXLRIYy@n6<^S0j!SL1$*DBuS5#r<jmkRd99R}2ut<4Xuipwi%+7gHdpO$d_B!n&<N'
    b'@*kd4N1X9v}~p2gn2D0rCKOfIL7RAP<lS$OGg7@&I{&JU||vDG!f}tAK}<@DM5b-nb&NOi>Fhaw=9EnQAcHNyVIL'
    b'YD{e*Y;=l-hta|oYZB9?{dA%~!9x@LS96D$g^!*yFQv^f(Lbe~i%kpi8ibd|dMZJ*PBUuj6b<E*Tu_+>UGkgxu%)'
    b'YSmoNK$554Y2cl)P)XZ{=X0D1sDfF3{(pa;+c=mGQqdH_9u9zYME2haoP0rUWR06l;nKo8HOho{S{z=u`%z+-i~a'
    b'G_IHB~)grr2&vB7*-~2L^7-h?~RMfI^lVZhJr7m<rFE)!va3c!~bghP&C(8JE}EvCQ6>1rZ(o(sElzRIrXt*DO;;'
    b'JHM^r7R+t)@cflnZ{BMOHXbLIA>lc0BLvQa>x6?d;9zYME2haoP0rUWR06l;nKo6h?&;#fJ^Z<GQJ%AoS51<Fo1L'
    b')zI^zg8@3U^rL4zVyU9p{c!%S+(Y_nocP#H>Tfx|ryhOI&ytOO=&NW{p)*m?%ZenJu~l#s2lsq50G#>Pb>3DrD2j'
    b'H3jM~Jc;JRm84WP8s)w4il^ALzD$yOn`JUu9o?Hjhh{*(pg0_Cf9}u^yaC<-Z-6(z8{iG_26zL!0p0*_fH%M!;0^'
    b'Ewcmuov-T-faH^3X7=M4`_tKf!}+#s!VQHU67QZ@6CB@Z%jVR#TBMQ>HMC0I>S;W4uqdC4-c$XTsg=ml<|(7&2C@'
    b'aUsaA?Kt;WlRQ9oi~B<iB?%#L{?4VqZLJqsHyQysF91Tb(GPUx1tR<!|{t^!%y!wx}EkB-~ey{H~<^~4gd#$1Hb{'
    b'`0B`^}02}}g00)2rzyaU@Z~!;}8~_f_1c%4PRgl9fa`28Z?|s%*X3nzk#_O7$<|Q^CMMVA56dD=4S-^LZM^8hBN#'
    b'$&^Ry&;+$)O4U>wT?*sEsTnmZ_wM#<$T-m{_8S#+#6gQX;ryd6kJ7@4Tbm)VXR_rX-Qx3_4tg^rG)^=x=}ScA5vE'
    b'1JD8J0CWI403Co1KnI`$&;jTGbO1U49e@r%2cQGc0q6j906IJm9Uj+KVGgUzK@}dekcwW~MQ4;RnJZlrg`sfif@i'
    b't#5I8H`87_pfUWlZGr>F!c_@X&9v41sks7wf5v`{+B60=c)id-_wK^sx%hx(b;ly{Xh4cMS86Imt3ymi$T{#MALp'
    b'@tU~hrNGycRTGP%mL;AbAUO(9AFMG2bcrQ0p<X6fH}Y%U=A<`m;=lK<^XemIlvsAX%3Hzt3ZcU=wKOhj7uq-FHp8'
    b'M_!yW}wM3nykb;#+u?SX&Y;vhIB8sm@T5FB6If$}|4o&c1O&xTR&K9AvVw^6PH3pt}5Z>~JND_6gkcHCP>SURSQf'
    b'b9hW?nevr0{P>9j-2DT)iYa^xkjpcG^d<1K0uV0CoU7fE~aNU<a@R*a7SSb^tqo9l#D?2e1R!0qg*F06RRB9Ud1~'
    b'!49j~A-Q0sks+JNtMbK0ql`CRnNUp7F4w3`l1fP9BP*H0?Ko#SaT*lS#YJ{#g8yplpiFjw8C_JZ)#|8{aI6MrZ01'
    b'@^U#m32Ghw5Ws%_j#U5U9;6m__$-wZoU!th1eVbJYuZ*F&corewJ1MmU(0DJ&G03U!4zz5(1@B#P$d;mTGAAk?Q2'
    b'jBzn0r&uX06shqAO5hu3V&GT4?6LzODw5bx6dU<8WGCHTtf|3X`QR{&R0!Qkk(sYO?5m=!=$IH+VKC;A0FcWdY`w'
    b'XD>YN$Ryf6Ybds7*=~5Xpj7e&1SxZRNt0)hZToTy_6M{BWe<#}-y$OPNxaj2+;`jdp8Co>*'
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
