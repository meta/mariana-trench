(super "LMissing;")
(method (public) "LBase;.n:()V"
 (
  (load-param v0)
  (return-void)
 )
)
(super "LBase;")
(method (public) "LFrozenTarget;.m:(LData;)LData;"
 (
  (load-param v0)
  (load-param v1)
  (return-object v1)
 )
)
(super "LBase;")
(method (public) "LTarget;.m:(LData;)LData;"
 (
  (load-param v0)
  (load-param v1)
  (return-object v1)
 )
)
(method (public) "LFlow;.flow:(LBase;LSource;LSink;)V"
 (
  (load-param v0)
  (load-param v1)
  (load-param v2)
  (load-param v3)

  LINE(1)
  (invoke-virtual (v2) "LSource;.source:()LData;")
  (move-result-object v4)

  LINE(2)
  (invoke-virtual (v1 v4) "LBase;.m:(LData;)LData;")
  (move-result-object v5)

  LINE(3)
  (invoke-virtual (v3 v5) "LSink;.sink:(LData;)V")
  (return-void)
 )
)
