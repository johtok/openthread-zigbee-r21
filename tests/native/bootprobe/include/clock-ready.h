/* Immediate-ready fixture for the CDC tests; clock-timeout.c models transitions. */
static nvm_t nvm;
nvm_t *NVMCTRL = &nvm;
uint32_t factory_coarse = 31u << 26;

static void clocks_ready(void)
{
    SYSCTRL->PCLKSR.reg = SYSCTRL_PCLKSR_OSC8MRDY | SYSCTRL_PCLKSR_DFLLRDY;
}
