(super "LMissing;")
(method (public) "LFlow;.flow:(LData;LData;)V"
 (
  (load-param-object v0)
  (load-param-object v1)
  (load-param-object v2)
  LINE(1)
  (invoke-virtual (v0 v1 v2) "LMissing;.m:(LData;LData;)V")
  (return-void)
 )
)
(super "LMissing;")
(method (public) "LFlow;.flowAfterCast:(LData;LData;)V"
 (
  (load-param-object v0)
  (load-param-object v1)
  (load-param-object v2)
  (check-cast v0 "LOtherChild;")
  (move-result-pseudo-object v3)
  LINE(2)
  (invoke-virtual (v3 v1 v2) "LMissing;.m:(LData;LData;)V")
  (return-void)
 )
)
(super "LFlow;")
(method (public) "LOtherChild;.n:()V"
 (
  (load-param-object v0)
  (return-void)
 )
)
(super "LMissing;")
(method (public) "LSibling;.m:(LData;LData;)V"
 (
  (load-param-object v0)
  (load-param-object v1)
  (load-param-object v2)
  (return-void)
 )
)
(super "LFlow;")
(method (public) "LChild;.m:(LData;LData;)V"
 (
  (load-param-object v0)
  (load-param-object v1)
  (load-param-object v2)
  (return-void)
 )
)
