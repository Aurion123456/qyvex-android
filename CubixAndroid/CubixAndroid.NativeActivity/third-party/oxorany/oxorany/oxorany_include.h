#ifndef OXORANY_INCLUDE_H
#define OXORANY_INCLUDE_H

//disable /GL for warning C4307 in msvc
//#define OXORANY_DISABLE_OBFUSCATION
//use OXORANY_USE_BIT_CAST for remove float double src data
//#define OXORANY_USE_BIT_CAST

#include "oxorany.h"

//to change Marco in a easy way
#ifdef NDEBUG
#define PH_O oxorany
#define WRAPPER_MARCO_FLT oxorany_flt
#else
#define PH_O(x) x
#define WRAPPER_MARCO_FLT(x) x
#endif

template <typename T>
static OXORANY_FORCEINLINE void copy_string_without_return(T* target, const T* source)
{
	while (*source) {
		*target = *source;
		++source;
		++target;
	}
	*target = 0;
}

#define WRAPPER_MARCO_DEFINE_STRING_ARRAY(type,name,s) type name[sizeof(s)/sizeof(type)]; copy_string_without_return(name, WRAPPER_MARCO(s))

#endif