#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <functional>
#include <cstddef>
#include "../update.hpp"

namespace rbx::reflection::descriptors {
    enum descriptor_types
    {
        none = -1, // not a type in rbx
        
        property = 0,
        event = 1,
        function = 2,
        yieldfunction = 3,
        callback = 4
    };
    
    struct class_descriptor_t;

    // Descriptor base layout from internal::Descriptor (2.750.0.2046).
    struct descriptor_t // Base
    {
        void* vftable; // 0x00
        std::string& name; // 0x08 (internal::Descriptor::Name)

        // somewhere in here is Attributes
        void *unk; // 0x10
        void *unk1; // 0x18
        void *unk2; // 0x20
    };
    static_assert(offsetof(descriptor_t, name) == internal::Descriptor::Name);
    static_assert(sizeof(descriptor_t) == 0x28);

    struct MemberDescriptor_t : descriptor_t
    {
        std::string& category; // 0x28
        class_descriptor_t* owner; // 0x30 (internal::Descriptor::Owner)
        int64_t security; // 0x38
    };
    static_assert(offsetof(MemberDescriptor_t, owner) == internal::Descriptor::Owner);
    static_assert(sizeof(MemberDescriptor_t) == 0x40);

    struct RBX_Type : descriptor_t
    {
        std::string& tag; // 0x28
        int TypeID; // 0x30
        bool is_float; // 0x34
        bool is_primitive; // 0x35
        bool is_number; // 0x36
        bool is_enum; // 0x37
    };

    struct typedproperty_descriptor_t;
    struct GetSetImpl
    {
        void* vftable; // 0x00
        void* get_ptr; // 0x08 (internal::GetSet::Getter)
        void* unk; // 0x10
        void* set_ptr; // 0x18 (internal::GetSet::Setter)
        void* unk_1; // 0x20
    };
    static_assert(offsetof(GetSetImpl, get_ptr) == internal::GetSet::Getter);
    static_assert(offsetof(GetSetImpl, set_ptr) == internal::GetSet::Setter);

    struct GetImpl
    {
        void* vftable; // 0x00
        void* get_ptr; // 0x08
        void* unk; // 0x10
        const char* name; // 0x18
    };
    
    struct property_descriptor_t : MemberDescriptor_t
    {
        // FILL: scriptable bitfield offset is not in the 2.750.0.2046 dump; kept at
        // the legacy 0x40 immediately after MemberDescriptor_t.
        std::uint8_t scriptable; // 0x40
        std::uint8_t pad_2[internal::PropertyDescriptor::TypeInfo - 0x41];

        RBX_Type* type; // 0x70 (internal::PropertyDescriptor::TypeInfo)
        std::uint8_t pad_3[internal::PropertyDescriptor::GetSet - (internal::PropertyDescriptor::TypeInfo + 8)];

        union {
            GetSetImpl* get_set_impl_0; // 0xB8 (internal::PropertyDescriptor::GetSet)
            GetSetImpl* get_set_impl;
        };
        void* ref_accessor; // 0xC0 (internal::PropertyDescriptor::RefAccessor)
    };
    static_assert(offsetof(property_descriptor_t, type) == internal::PropertyDescriptor::TypeInfo);
    static_assert(offsetof(property_descriptor_t, get_set_impl_0) == internal::PropertyDescriptor::GetSet);
    static_assert(offsetof(property_descriptor_t, ref_accessor) == internal::PropertyDescriptor::RefAccessor);

    struct typedproperty_descriptor_t : property_descriptor_t
    {
    };
    
    struct DescribedArgDescriptor
    {
        std::string& ArgName; // 0
        RBX_Type* ArgType; // 8
        class_descriptor_t* arg_class; // 16
    };
    
    struct ArgDescriptor
    {
        RBX_Type* ArgType; // 0
        class_descriptor_t* argclass; // 8
    };
    
    struct function_descriptor_t : MemberDescriptor_t
    {
        DescribedArgDescriptor* args_start; // 0x40
        DescribedArgDescriptor* args_end; // 0x48
        ArgDescriptor* return_ttype; // 0x50
        
        std::uint8_t pad_1[internal::FunctionDescriptor::Function - 0x58];
        
        void* func_ptr; // 0xA8 (internal::FunctionDescriptor::Function)
    };
    static_assert(offsetof(function_descriptor_t, func_ptr) == internal::FunctionDescriptor::Function);

    struct EventDescriptor_t : MemberDescriptor_t
    {
        DescribedArgDescriptor *args_start; // 0x40
        DescribedArgDescriptor *args_end; // 0x48
        ArgDescriptor *return_ttype; // 0x50
        
        // FILL: event descriptor size is not in the 2.750.0.2046 dump; member slot
        // follows the same 0xA8 stride as FunctionDescriptor::Function.
        std::uint8_t pad_1[0xA8 - 0x58];
    };
    
    struct EventDescBase_t : EventDescriptor_t
    {
        std::int64_t member; // 0xA8
    };
    
    struct CallbackDescriptor_t : MemberDescriptor_t
    {
        DescribedArgDescriptor *args_start; // 0x40
        DescribedArgDescriptor *args_end; // 0x48
        ArgDescriptor *return_ttype; // 0x50
        
        // FILL: callback descriptor layout is not in the 2.750.0.2046 dump;
        // aligned with FunctionDescriptor::Function at 0xA8.
        std::uint8_t pad_1[0xA8 - 0x58];
        
        bool async; // 0xA8
    };
    
    struct BoundAsyncCallbackDescriptor_t : CallbackDescriptor_t
    {
        std::int64_t member; // 0xB0
    };
    
    struct BoundSyncCallbackDescriptor_t : CallbackDescriptor_t
    {
        struct Setter {
            std::uint8_t pad_0[8];
            
            std::int64_t member; // 8
        };
        
        Setter* setter; // 0xB0
    };
    
    template <class Desc = MemberDescriptor_t*>
    struct MemberDescriptorContainer
    {
        // FILL: container internals are not dumped; std::vector<Desc> at offset 0
        // is kept from the legacy layout. Descriptor count/size confirmed by the
        // stride between Property/Event/Function descriptors (0x48).
        std::vector< Desc > descriptors; // 0x00

        std::uint8_t pad_0[0x48 - sizeof(std::vector< Desc >)];
    };
    static_assert(sizeof(MemberDescriptorContainer<typedproperty_descriptor_t*>) == 0x48);

    struct class_descriptor_t : descriptor_t
    {
        std::uint8_t pad_0[internal::ClassDescriptor::PropertyDescriptors - sizeof(descriptor_t)];

        // 0x40, 0x88, 0xD0 (2.750.0.2046 internal::ClassDescriptor)
        MemberDescriptorContainer<typedproperty_descriptor_t*> TypedPropertyDescriptorsContainer;
        MemberDescriptorContainer<EventDescriptor_t*> EventDescriptorsContainer;
        MemberDescriptorContainer<function_descriptor_t*> FunctionDescriptorsContainer;

        // FILL: yield-function/callback containers sit between 0x118 and 0x1B8;
        // not present in the 2.750.0.2046 dump.
        std::uint8_t pad_1[internal::ClassDescriptor::BaseClass - (internal::ClassDescriptor::FunctionDescriptors + 0x48)];

        class_descriptor_t* base; // 0x1B8 (internal::ClassDescriptor::BaseClass)

        auto isA(const char* class_name) -> bool;
    };
    static_assert(offsetof(class_descriptor_t, TypedPropertyDescriptorsContainer) == internal::ClassDescriptor::PropertyDescriptors);
    static_assert(offsetof(class_descriptor_t, EventDescriptorsContainer) == internal::ClassDescriptor::EventDescriptors);
    static_assert(offsetof(class_descriptor_t, FunctionDescriptorsContainer) == internal::ClassDescriptor::FunctionDescriptors);
    static_assert(offsetof(class_descriptor_t, base) == internal::ClassDescriptor::BaseClass);
    
    auto get_ktablecode(int prop_name_hash) -> int64_t;
    
    template <class Desc = std::uintptr_t>
    auto find_descriptor(class_descriptor_t* class_desc, int64_t ktablecode) -> std::pair< Desc, descriptor_types >
    {
        // FILL: hash->descriptor lookup needs prop_table (unresolved in the
        // 2.750.0.2046 dump). Fail closed until that table is identified.
        (void)class_desc;
        (void)ktablecode;
        return { 0, none };
    }
}
