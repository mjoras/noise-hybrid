package org.moxie.noise.crypto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class MlKem768KeyEncapsulationTest extends MlKemKeyEncapsulationTest {

  MlKem768KeyEncapsulationTest() {
    super(new MlKem768KeyEncapsulation(), new MlKem1024KeyEncapsulation(), 1184, 1088);
  }

  @Test
  void hasNameOfItsParameterSet() {
    assertEquals("MLKEM768", new MlKem768KeyEncapsulation().getName());
  }
}
