// SPDX-FileCopyrightText: Copyright (C) 2026 Uwe Koegel
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using KeePassPasskey.Ipc;
using KeePassPasskeyShared.Ipc;
using Xunit;

namespace KeePassPasskeyPlugin.Tests;

public class PipeClientMalformedResponseTests
{
	// Unique per test: the real pipe name would collide with a dev KeePass instance.
	private static string NewPipeName() => "keepass-passkey-test-" + Guid.NewGuid().ToString("N");

	private static NamedPipeServerStream CreateUserOwnedPipe(string pipeName)
	{
		using var identity = WindowsIdentity.GetCurrent();
		var owner = identity.User!;
		var security = new PipeSecurity();
		security.SetOwner(owner);
		security.AddAccessRule(new PipeAccessRule(owner, PipeAccessRights.FullControl, AccessControlType.Allow));
		return new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1,
			PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
	}

	// A pipe read can return short; loop until the caller's count is satisfied.
	private static async Task ReadExactly(Stream stream, byte[] buffer, int count, CancellationToken ct)
	{
		int total = 0;
		while (total < count)
		{
			int read = await stream.ReadAsync(buffer, total, count - total, ct).ConfigureAwait(false);
			if (read == 0) throw new EndOfStreamException();
			total += read;
		}
	}

	// Serves one canned reply so PipeClient.Send can be driven end to end.
	private static Task ServeOnce(string pipeName, string responseJson, CancellationToken ct)
	{
		return Task.Run(async () =>
		{
			using (var server = CreateUserOwnedPipe(pipeName))
			{
				await server.WaitForConnectionAsync(ct);

				var lenBuf = new byte[4];
				await ReadExactly(server, lenBuf, 4, ct);
				int len = lenBuf[0] | (lenBuf[1] << 8) | (lenBuf[2] << 16) | (lenBuf[3] << 24);
				await ReadExactly(server, new byte[len], len, ct);

				var body = Encoding.UTF8.GetBytes(responseJson);
				var outLen = BitConverter.GetBytes((uint)body.Length);
				await server.WriteAsync(outLen, 0, 4, ct);
				await server.WriteAsync(body, 0, body.Length, ct);
				await server.FlushAsync(ct);
				server.WaitForPipeDrain();
			}
		}, ct);
	}

	[Fact]
	public async Task PluginPipeIsOwnedByCurrentUser()
	{
		using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
		var pipeName = NewPipeName();
		using var server = PipeServer.CreatePipe(pipeName, firstInstance: true);
		using var client = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut);
		var connection = server.WaitForConnectionAsync(cts.Token);
		client.Connect(2000);
		await connection;

		using var identity = WindowsIdentity.GetCurrent();
		Assert.Equal(identity.User, PipeOwner.Get(client.SafePipeHandle));
	}

	[Theory]
	[InlineData("S-1-5-18", false)] // SYSTEM
	[InlineData("S-1-5-32-544", false)] // Administrators
	[InlineData(null, false)]
	[InlineData(null, true)]
	public async Task UnverifiedPipeReceivesNoRequest(string? ownerSid, bool readFails)
	{
		using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
		var pipeName = NewPipeName();
		var log = new List<string>();
		using var server = CreateUserOwnedPipe(pipeName);
		var client = new PipeClient(log.Add, pipeName, _ =>
		{
			if (readFails)
				throw new Win32Exception(5);

			return ownerSid == null ? null : new SecurityIdentifier(ownerSid);
		});
		var response = Task.Run(() => client.Ping());
		await server.WaitForConnectionAsync(cts.Token);
		int bytesRead = await server.ReadAsync(new byte[1], 0, 1, cts.Token);
		server.Dispose();

		Assert.Null(await response);
		Assert.Equal(0, bytesRead);
		Assert.Contains(log, message => readFails
			? message.StartsWith("Win32Exception:", StringComparison.Ordinal)
			: message.StartsWith("Refusing the passkey pipe", StringComparison.Ordinal));
	}

	[Fact]
	public async Task DiagnosticLoggerDoesNotReceiveRequestOrResponsePayload()
	{
		using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
		{
			var pipeName = NewPipeName();
			var log = new List<string>();
			var server = ServeOnce(pipeName, "{\"signature\":\"synthetic-signature-secret\"}", cts.Token);
			var response = await Task.Run(() => new PipeClient(log.Add, pipeName).GetAssertion(
				new GetAssertionRequest { RpId = "synthetic-private-site.invalid", ClientDataHash = "synthetic-hash-secret" }));
			Assert.NotNull(response);
			Assert.Equal("synthetic-signature-secret", response!.Signature);
			var text = string.Join("\n", log);
			Assert.Contains("get_assertion", text);
			Assert.DoesNotContain("synthetic-", text);
			await server;
		}
	}

	[Fact]
	public async Task UnknownErrorCode_YieldsInternalError_InsteadOfThrowing()
	{
		using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
		{
			var pipeName = NewPipeName();
			var server = ServeOnce(pipeName, @"{""type"":""save_settings"",""errorCode"":""some_future_code""}", cts.Token);

			var response = await Task.Run(() => new PipeClient(pipeName: pipeName).SaveSettings(new SaveSettingsRequest()));

			Assert.NotNull(response);
			Assert.Equal(PipeErrorCode.InternalError, response!.ErrorCode);
			Assert.Contains("incompatible", response.ErrorMessage, StringComparison.OrdinalIgnoreCase);
			await server;
		}
	}

	[Fact]
	public async Task MalformedPing_IsTreatedAsNotReady()
	{
		using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
		{
			var pipeName = NewPipeName();
			var server = ServeOnce(pipeName, @"{""type"":""ping"",""status"":""nonsense_status""}", cts.Token);

			var response = await Task.Run(() => new PipeClient(pipeName: pipeName).Ping());

			Assert.NotNull(response);
			Assert.Null(response!.Status);
			Assert.Equal(PipeErrorCode.InternalError, response.ErrorCode);
			await server;
		}
	}
}
