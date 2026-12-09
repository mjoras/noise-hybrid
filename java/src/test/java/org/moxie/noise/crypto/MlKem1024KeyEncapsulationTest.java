package org.moxie.noise.crypto;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class MlKem1024KeyEncapsulationTest extends MlKemKeyEncapsulationTest {

  MlKem1024KeyEncapsulationTest() {
    super(new MlKem1024KeyEncapsulation(), new MlKem768KeyEncapsulation(), 1568, 1568);
  }

  @Test
  void hasNameOfItsParameterSet() {
    assertEquals("MLKEM1024", new MlKem1024KeyEncapsulation().getName());
  }
}
