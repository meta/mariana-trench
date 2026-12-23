(super "Ljava/lang/Object;")
(method (public) "LBase;.m:(LData;)V"
 (
  (load-param-object v0)
  (load-param-object v1)
  LINE(1)
  (invoke-static (v1) "LSink;.static_sink:(LData;)V")
  (return-void)
 )
)
(super "LMissing;")
(method (public) "LFlow;.flow:(LData;)V"
 (
  (load-param-object v0)
  (load-param-object v1)
  LINE(2)
  (invoke-virtual (v0 v1) "LBase;.m:(LData;)V")
  (return-void)
 )
)
