/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

package com.facebook.marianatrench.integrationtests;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

public class Flow {
  private static Object identity(Object value) {
    return value;
  }

  private static MethodHandle identityHandle() throws ReflectiveOperationException {
    return MethodHandles.lookup()
        .findStatic(Flow.class, "identity", MethodType.methodType(Object.class, Object.class));
  }

  // One issue, with via-obscure: Mariana Trench does not resolve the handle to
  // identity, so the tainted argument may reach its result.
  public void testTaintedArgument() throws Throwable {
    MethodHandle identity = identityHandle();
    Origin.sink((Object) identity.invokeExact(Origin.source()));
  }

  // No issue: neither the handle nor its argument is tainted.
  public void testConstantArgument() throws Throwable {
    MethodHandle identity = identityHandle();
    Origin.sink((Object) identity.invokeExact((Object) "constant"));
  }
}
