// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace KeePassPasskeyShared.Ipc;

internal static class PipeOwner
{
	private const int SE_KERNEL_OBJECT = 6;
	private const uint OWNER_SECURITY_INFORMATION = 1;

	internal static SecurityIdentifier Get(SafePipeHandle handle)
	{
		int result = GetSecurityInfo(handle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
			out IntPtr owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out IntPtr descriptor);
		try
		{
			if (result != 0)
				throw new Win32Exception(result, $"Cannot read the passkey pipe owner (Windows error {result}).");

			return owner == IntPtr.Zero ? null : new SecurityIdentifier(owner);
		}
		finally
		{
			if (descriptor != IntPtr.Zero)
				LocalFree(descriptor);
		}
	}

	[DllImport("advapi32.dll")]
	private static extern int GetSecurityInfo(SafePipeHandle handle, int objectType, uint securityInfo,
		out IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr securityDescriptor);

	[DllImport("kernel32.dll")]
	private static extern IntPtr LocalFree(IntPtr memory);
}
