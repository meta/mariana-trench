(method (public) "LBase;.m:(LData;)LData;"
 (
  (load-param v0)
  (load-param v1)
  (invoke-virtual (v1) "LData;.propagation_this:()LData;")
  (move-result-object v2)
  (return-object v2)
 )
)
(super "LBase;")
(method (public) "LFrozenOverride;.m:(LData;)LData;"
 (
  (load-param v0)
  (load-param v1)
  (invoke-virtual (v1) "LData;.propagation_this:()LData;")
  (move-result-object v2)
  (return-object v2)
 )
)
(super "LBase;")
(method (public) "LOverride;.m:(LData;)LData;"
 (
  (load-param v0)
  (load-param v1)
  (invoke-virtual (v1) "LData;.propagation_this:()LData;")
  (move-result-object v2)
  (return-object v2)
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
