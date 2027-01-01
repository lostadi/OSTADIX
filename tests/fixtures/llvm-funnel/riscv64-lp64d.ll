; ModuleID = 'multf3.c'
source_filename = "multf3.c"
target datalayout = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128"
target triple = "riscv64-unknown-linux-gnu"

; Function Attrs: mustprogress nofree norecurse nosync nounwind willreturn memory(none)
define dso_local fp128 @__multf3(fp128 noundef %0, fp128 noundef %1) local_unnamed_addr #0 {
  %3 = bitcast fp128 %0 to i128
  %4 = lshr i128 %3, 112
  %5 = trunc nuw nsw i128 %4 to i32
  %6 = and i32 %5, 32767
  %7 = bitcast fp128 %1 to i128
  %8 = lshr i128 %7, 112
  %9 = trunc nuw nsw i128 %8 to i32
  %10 = and i32 %9, 32767
  %11 = xor i128 %7, %3
  %12 = and i128 %11, -170141183460469231731687303715884105728
  %13 = and i128 %3, 5192296858534827628530496329220095
  %14 = and i128 %7, 5192296858534827628530496329220095
  %15 = add nsw i32 %6, -32767
  %16 = icmp ult i32 %15, -32766
  %17 = add nsw i32 %10, -32767
  %18 = icmp ult i32 %17, -32766
  %19 = select i1 %16, i1 true, i1 %18
  %20 = trunc i128 %3 to i64
  %21 = lshr i128 %13, 64
  %22 = trunc nuw nsw i128 %21 to i64
  %23 = lshr i128 %13, 96
  %24 = trunc nuw nsw i128 %23 to i64
  br i1 %19, label %25, label %99

25:                                               ; preds = %2
  %26 = tail call fp128 @llvm.fabs.f128(fp128 %0)
  %27 = bitcast fp128 %26 to i128
  %28 = tail call fp128 @llvm.fabs.f128(fp128 %1)
  %29 = bitcast fp128 %28 to i128
  %30 = icmp samesign ugt i128 %27, 170135991163610696904058773219554885632
  br i1 %30, label %31, label %34

31:                                               ; preds = %25
  %32 = or i128 %3, 2596148429267413814265248164610048
  %33 = bitcast i128 %32 to fp128
  br label %241

34:                                               ; preds = %25
  %35 = icmp samesign ugt i128 %29, 170135991163610696904058773219554885632
  br i1 %35, label %36, label %39

36:                                               ; preds = %34
  %37 = or i128 %7, 2596148429267413814265248164610048
  %38 = bitcast i128 %37 to fp128
  br label %241

39:                                               ; preds = %34
  %40 = icmp eq i128 %27, 170135991163610696904058773219554885632
  br i1 %40, label %41, label %46

41:                                               ; preds = %39
  %42 = icmp eq i128 %29, 0
  br i1 %42, label %241, label %43

43:                                               ; preds = %41
  %44 = or disjoint i128 %12, 170135991163610696904058773219554885632
  %45 = bitcast i128 %44 to fp128
  br label %241

46:                                               ; preds = %39
  %47 = icmp eq i128 %29, 170135991163610696904058773219554885632
  %48 = icmp eq i128 %27, 0
  br i1 %47, label %49, label %53

49:                                               ; preds = %46
  br i1 %48, label %241, label %50

50:                                               ; preds = %49
  %51 = or disjoint i128 %12, 170135991163610696904058773219554885632
  %52 = bitcast i128 %51 to fp128
  br label %241

53:                                               ; preds = %46
  br i1 %48, label %54, label %56

54:                                               ; preds = %53
  %55 = bitcast i128 %12 to fp128
  br label %241

56:                                               ; preds = %53
  %57 = icmp eq i128 %29, 0
  br i1 %57, label %58, label %60

58:                                               ; preds = %56
  %59 = bitcast i128 %12 to fp128
  br label %241

60:                                               ; preds = %56
  %61 = icmp samesign ult i128 %27, 5192296858534827628530496329220096
  br i1 %61, label %62, label %79

62:                                               ; preds = %60
  %63 = icmp eq i128 %21, 0
  %64 = select i1 %63, i128 %3, i128 %21
  %65 = trunc i128 %64 to i64
  %66 = select i1 %63, i64 64, i64 0
  %67 = tail call range(i64 0, 65) i64 @llvm.ctlz.i64(i64 %65, i1 true)
  %68 = or disjoint i64 %67, %66
  %69 = trunc nuw nsw i64 %68 to i32
  %70 = add nsw i32 %69, -15
  %71 = zext nneg i32 %70 to i128
  %72 = shl i128 %13, %71
  %73 = sub nsw i32 16, %69
  %74 = trunc i128 %72 to i64
  %75 = lshr i128 %72, 64
  %76 = trunc nuw i128 %75 to i64
  %77 = lshr i128 %72, 96
  %78 = trunc nuw nsw i128 %77 to i64
  br label %79

79:                                               ; preds = %62, %60
  %80 = phi i64 [ %74, %62 ], [ %20, %60 ]
  %81 = phi i64 [ %76, %62 ], [ %22, %60 ]
  %82 = phi i64 [ %78, %62 ], [ %24, %60 ]
  %83 = phi i32 [ %73, %62 ], [ 0, %60 ]
  %84 = icmp samesign ult i128 %29, 5192296858534827628530496329220096
  br i1 %84, label %85, label %99

85:                                               ; preds = %79
  %86 = lshr i128 %14, 64
  %87 = icmp eq i128 %86, 0
  %88 = select i1 %87, i128 %7, i128 %86
  %89 = trunc i128 %88 to i64
  %90 = select i1 %87, i64 64, i64 0
  %91 = tail call range(i64 0, 65) i64 @llvm.ctlz.i64(i64 %89, i1 true)
  %92 = or disjoint i64 %91, %90
  %93 = trunc nuw nsw i64 %92 to i32
  %94 = add nsw i32 %93, -15
  %95 = zext nneg i32 %94 to i128
  %96 = shl i128 %14, %95
  %97 = sub nsw i32 %83, %93
  %98 = add nsw i32 %97, 16
  br label %99

99:                                               ; preds = %85, %79, %2
  %100 = phi i64 [ %20, %2 ], [ %80, %79 ], [ %80, %85 ]
  %101 = phi i64 [ %22, %2 ], [ %81, %79 ], [ %81, %85 ]
  %102 = phi i64 [ %24, %2 ], [ %82, %79 ], [ %82, %85 ]
  %103 = phi i128 [ %14, %2 ], [ %14, %79 ], [ %96, %85 ]
  %104 = phi i32 [ 0, %2 ], [ %83, %79 ], [ %98, %85 ]
  %105 = shl i128 %103, 15
  %106 = or i64 %102, 65536
  %107 = lshr i128 %105, 96
  %108 = trunc nuw nsw i128 %107 to i64
  %109 = or i64 %108, 2147483648
  %110 = mul nuw i64 %109, %106
  %111 = lshr i128 %105, 64
  %112 = trunc nuw i128 %111 to i64
  %113 = and i64 %112, 4294967295
  %114 = mul nuw i64 %113, %106
  %115 = trunc i128 %105 to i64
  %116 = lshr i64 %115, 32
  %117 = mul nuw i64 %116, %106
  %118 = and i64 %115, 4294934528
  %119 = mul nuw i64 %118, %106
  %120 = and i64 %101, 4294967295
  %121 = mul nuw i64 %109, %120
  %122 = mul nuw i64 %113, %120
  %123 = mul nuw i64 %116, %120
  %124 = mul nuw i64 %118, %120
  %125 = lshr i64 %100, 32
  %126 = mul nuw i64 %109, %125
  %127 = mul nuw i64 %113, %125
  %128 = mul nuw i64 %116, %125
  %129 = mul nuw i64 %118, %125
  %130 = and i64 %100, 4294967295
  %131 = mul nuw i64 %109, %130
  %132 = mul nuw i64 %113, %130
  %133 = mul nuw i64 %116, %130
  %134 = mul nuw i64 %118, %130
  %135 = zext i64 %134 to i128
  %136 = zext i64 %129 to i128
  %137 = zext i64 %133 to i128
  %138 = add nuw nsw i128 %136, %137
  %139 = zext i64 %124 to i128
  %140 = zext i64 %128 to i128
  %141 = add nuw nsw i128 %139, %140
  %142 = zext i64 %132 to i128
  %143 = add nuw nsw i128 %141, %142
  %144 = zext i64 %119 to i128
  %145 = zext i64 %123 to i128
  %146 = add nuw nsw i128 %144, %145
  %147 = zext i64 %127 to i128
  %148 = zext i64 %131 to i128
  %149 = add nuw nsw i128 %146, %148
  %150 = add nuw nsw i128 %149, %147
  %151 = zext i64 %117 to i128
  %152 = zext i64 %122 to i128
  %153 = zext i64 %126 to i128
  %154 = zext i64 %114 to i128
  %155 = zext i64 %121 to i128
  %156 = add nuw nsw i128 %154, %155
  %157 = zext i64 %110 to i128
  %158 = shl nuw nsw i128 %138, 32
  %159 = and i128 %158, 18446744069414584320
  %160 = add nuw nsw i128 %159, %135
  %161 = lshr i128 %138, 32
  %162 = and i128 %143, 18446744073709551615
  %163 = add nuw nsw i128 %162, %161
  %164 = shl nuw nsw i128 %150, 32
  %165 = and i128 %164, 18446744069414584320
  %166 = add nuw nsw i128 %163, %165
  %167 = shl i128 %166, 64
  %168 = add i128 %167, %160
  %169 = icmp ult i128 %168, %160
  %170 = lshr i128 %166, 64
  %171 = lshr i128 %143, 64
  %172 = lshr i128 %150, 32
  %173 = shl nuw nsw i128 %156, 32
  %174 = shl nuw i128 %157, 64
  %175 = zext i1 %169 to i128
  %176 = add nuw nsw i128 %153, %151
  %177 = add nuw nsw i128 %176, %152
  %178 = add nuw i128 %177, %174
  %179 = add nuw i128 %178, %171
  %180 = add nuw i128 %179, %173
  %181 = add nuw i128 %180, %172
  %182 = add nuw i128 %181, %170
  %183 = add nuw i128 %182, %175
  %184 = add nsw i32 %6, -16383
  %185 = add nsw i32 %184, %10
  %186 = add nsw i32 %185, %104
  %187 = and i128 %183, 5192296858534827628530496329220096
  %188 = icmp eq i128 %187, 0
  br i1 %188, label %191, label %189

189:                                              ; preds = %99
  %190 = add nsw i32 %186, 1
  br label %194

191:                                              ; preds = %99
  %192 = tail call i128 @llvm.fshl.i128(i128 %183, i128 %168, i128 1)
  %193 = shl i128 %168, 1
  br label %194

194:                                              ; preds = %191, %189
  %195 = phi i128 [ %192, %191 ], [ %183, %189 ]
  %196 = phi i128 [ %193, %191 ], [ %168, %189 ]
  %197 = phi i32 [ %186, %191 ], [ %190, %189 ]
  %198 = icmp sgt i32 %197, 32766
  br i1 %198, label %199, label %202

199:                                              ; preds = %194
  %200 = or disjoint i128 %12, 170135991163610696904058773219554885632
  %201 = bitcast i128 %200 to fp128
  br label %241

202:                                              ; preds = %194
  %203 = icmp slt i32 %197, 1
  br i1 %203, label %204, label %221

204:                                              ; preds = %202
  %205 = sub nsw i32 1, %197
  %206 = icmp samesign ult i32 %205, 128
  br i1 %206, label %207, label %219

207:                                              ; preds = %204
  %208 = add nsw i32 %197, 127
  %209 = zext i32 %208 to i128
  %210 = shl i128 %196, %209
  %211 = icmp ne i128 %210, 0
  %212 = shl i128 %195, %209
  %213 = zext nneg i32 %205 to i128
  %214 = lshr i128 %196, %213
  %215 = or i128 %212, %214
  %216 = zext i1 %211 to i128
  %217 = or i128 %215, %216
  %218 = lshr i128 %195, %213
  br label %226

219:                                              ; preds = %204
  %220 = bitcast i128 %12 to fp128
  br label %241

221:                                              ; preds = %202
  %222 = and i128 %195, 5192296858534827628530496329220095
  %223 = zext nneg i32 %197 to i128
  %224 = shl nuw nsw i128 %223, 112
  %225 = or disjoint i128 %224, %222
  br label %226

226:                                              ; preds = %221, %207
  %227 = phi i128 [ %218, %207 ], [ %225, %221 ]
  %228 = phi i128 [ %217, %207 ], [ %196, %221 ]
  %229 = or i128 %227, %12
  %230 = icmp ugt i128 %228, -170141183460469231731687303715884105728
  br i1 %230, label %231, label %233

231:                                              ; preds = %226
  %232 = add i128 %229, 1
  br label %238

233:                                              ; preds = %226
  %234 = icmp eq i128 %228, -170141183460469231731687303715884105728
  br i1 %234, label %235, label %238

235:                                              ; preds = %233
  %236 = and i128 %227, 1
  %237 = add i128 %229, %236
  br label %238

238:                                              ; preds = %235, %233, %231
  %239 = phi i128 [ %237, %235 ], [ %229, %233 ], [ %232, %231 ]
  %240 = bitcast i128 %239 to fp128
  br label %241

241:                                              ; preds = %31, %36, %41, %43, %49, %50, %54, %58, %199, %219, %238
  %242 = phi fp128 [ %220, %219 ], [ %201, %199 ], [ %240, %238 ], [ 0xL00000000000000007FFF800000000000, %49 ], [ %59, %58 ], [ %55, %54 ], [ 0xL00000000000000007FFF800000000000, %41 ], [ %52, %50 ], [ %45, %43 ], [ %38, %36 ], [ %33, %31 ]
  ret fp128 %242
}

; Function Attrs: mustprogress nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare i64 @llvm.ctlz.i64(i64, i1 immarg) #1

; Function Attrs: nocallback nocreateundeforpoison nofree nosync nounwind speculatable willreturn memory(none)
declare i128 @llvm.fshl.i128(i128, i128, i128) #2

; Function Attrs: nocallback nocreateundeforpoison nofree nosync nounwind speculatable willreturn memory(none)
declare fp128 @llvm.fabs.f128(fp128) #2

attributes #0 = { mustprogress nofree norecurse nosync nounwind willreturn memory(none) "no-builtins" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="generic-rv64" "target-features"="+64bit,+a,+c,+d,+f,+i,+m,+relax,+zaamo,+zalrsc,+zca,+zcd,+zicsr,+zifencei,+zmmul,-b,-e,-experimental-p,-experimental-smpmpmt,-experimental-svukte,-experimental-xrivosvisni,-experimental-xrivosvizip,-experimental-xsfmclic,-experimental-xsfsclic,-experimental-zibi,-experimental-zicfilp,-experimental-zicfiss,-experimental-zvbc32e,-experimental-zvfbfa,-experimental-zvfofp8min,-experimental-zvkgs,-experimental-zvqdotq,-h,-q,-sdext,-sdtrig,-sha,-shcounterenw,-shgatpa,-shlcofideleg,-shtvala,-shvsatpa,-shvstvala,-shvstvecd,-smaia,-smcdeleg,-smcntrpmf,-smcsrind,-smctr,-smdbltrp,-smepmp,-smmpm,-smnpm,-smrnmi,-smstateen,-ssaia,-ssccfg,-ssccptr,-sscofpmf,-sscounterenw,-sscsrind,-ssctr,-ssdbltrp,-ssnpm,-sspm,-ssqosid,-ssstateen,-ssstrict,-sstc,-sstvala,-sstvecd,-ssu64xl,-supm,-svade,-svadu,-svbare,-svinval,-svnapot,-svpbmt,-svvptc,-v,-xandesbfhcvt,-xandesperf,-xandesvbfhcvt,-xandesvdot,-xandesvpackfph,-xandesvsinth,-xandesvsintload,-xcvalu,-xcvbi,-xcvbitmanip,-xcvelw,-xcvmac,-xcvmem,-xcvsimd,-xmipscbop,-xmipscmov,-xmipsexectl,-xmipslsp,-xqccmp,-xqci,-xqcia,-xqciac,-xqcibi,-xqcibm,-xqcicli,-xqcicm,-xqcics,-xqcicsr,-xqciint,-xqciio,-xqcilb,-xqcili,-xqcilia,-xqcilo,-xqcilsm,-xqcisim,-xqcisls,-xqcisync,-xsfcease,-xsfmm128t,-xsfmm16t,-xsfmm32a16f,-xsfmm32a32f,-xsfmm32a8f,-xsfmm32a8i,-xsfmm32t,-xsfmm64a64f,-xsfmm64t,-xsfmmbase,-xsfvcp,-xsfvfbfexp16e,-xsfvfexp16e,-xsfvfexp32e,-xsfvfexpa,-xsfvfexpa64e,-xsfvfnrclipxfqf,-xsfvfwmaccqqq,-xsfvqmaccdod,-xsfvqmaccqoq,-xsifivecdiscarddlone,-xsifivecflushdlone,-xsmtvdot,-xtheadba,-xtheadbb,-xtheadbs,-xtheadcmo,-xtheadcondmov,-xtheadfmemidx,-xtheadmac,-xtheadmemidx,-xtheadmempair,-xtheadsync,-xtheadvdot,-xventanacondops,-xwchc,-za128rs,-za64rs,-zabha,-zacas,-zalasr,-zama16b,-zawrs,-zba,-zbb,-zbc,-zbkb,-zbkc,-zbkx,-zbs,-zcb,-zce,-zcf,-zclsd,-zcmop,-zcmp,-zcmt,-zdinx,-zfa,-zfbfmin,-zfh,-zfhmin,-zfinx,-zhinx,-zhinxmin,-zic64b,-zicbom,-zicbop,-zicboz,-ziccamoa,-ziccamoc,-ziccif,-zicclsm,-ziccrse,-zicntr,-zicond,-zihintntl,-zihintpause,-zihpm,-zilsd,-zimop,-zk,-zkn,-zknd,-zkne,-zknh,-zkr,-zks,-zksed,-zksh,-zkt,-ztso,-zvbb,-zvbc,-zve32f,-zve32x,-zve64d,-zve64f,-zve64x,-zvfbfmin,-zvfbfwma,-zvfh,-zvfhmin,-zvkb,-zvkg,-zvkn,-zvknc,-zvkned,-zvkng,-zvknha,-zvknhb,-zvks,-zvksc,-zvksed,-zvksg,-zvksh,-zvkt,-zvl1024b,-zvl128b,-zvl16384b,-zvl2048b,-zvl256b,-zvl32768b,-zvl32b,-zvl4096b,-zvl512b,-zvl64b,-zvl65536b,-zvl8192b" }
attributes #1 = { mustprogress nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { nocallback nocreateundeforpoison nofree nosync nounwind speculatable willreturn memory(none) }

!llvm.module.flags = !{!0, !1, !2, !4, !5, !6}
!llvm.ident = !{!7}
!llvm.errno.tbaa = !{!8}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{i32 1, !"target-abi", !"lp64d"}
!2 = !{i32 6, !"riscv-isa", !3}
!3 = !{!"rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0_zmmul1p0_zaamo1p0_zalrsc1p0_zca1p0_zcd1p0"}
!4 = !{i32 8, !"PIC Level", i32 2}
!5 = !{i32 7, !"PIE Level", i32 2}
!6 = !{i32 8, !"SmallDataLimit", i32 0}
!7 = !{!"clang version 22.1.6 (https://github.com/llvm/llvm-project fc4aad7b5db3fff421df9a9637605b9ca5667881)"}
!8 = !{!9, !9, i64 0}
!9 = !{!"int", !10, i64 0}
!10 = !{!"omnipotent char", !11, i64 0}
!11 = !{!"Simple C/C++ TBAA"}
