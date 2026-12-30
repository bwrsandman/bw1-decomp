/* Stands in for wibo's ADVAPI32.dll while cl 7.0 creates a precompiled header (wibo_dlls in
 * tools/project.py): wibo 1.2.0 lacks CryptAcquireContextA. No provider can be acquired, as on a
 * Windows without one: cl then signs the header with a hash of the system time. */

#pragma comment(linker, "/export:CryptAcquireContextA=_CryptAcquireContextA@20")
#pragma comment(linker, "/export:CryptReleaseContext=_CryptReleaseContext@8")

int __stdcall CryptAcquireContextA(unsigned long* provider, const char* container, const char* provider_name,
                                   unsigned long type, unsigned long flags)
{
	return 0;
}

int __stdcall CryptReleaseContext(unsigned long provider, unsigned long flags)
{
	return 0;
}
