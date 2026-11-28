#pragma once
#include <stdint.h>

namespace MenuUI {

void Init();
void Tick(uint32_t liveButtons);
bool IsOpen();

} // namespace MenuUI
