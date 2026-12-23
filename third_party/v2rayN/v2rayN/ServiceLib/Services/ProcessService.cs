namespace ServiceLib.Services;

public class ProcessService : IDisposable
{
    private readonly Process _process;
    private readonly Func<bool, string, Task>? _updateFunc;
    private readonly bool _gracefulStopViaStdin;
    private bool _isDisposed;

    public int Id => _process.Id;
    public IntPtr Handle => _process.Handle;
    public bool HasExited => _process.HasExited;
    public bool ExitedGracefully { get; private set; }

    public ProcessService(
        string fileName,
        string arguments,
        string workingDirectory,
        bool displayLog,
        bool redirectInput,
        Dictionary<string, string>? environmentVars,
        Func<bool, string, Task>? updateFunc,
        bool gracefulStopViaStdin = false)
    {
        _updateFunc = updateFunc;
        _gracefulStopViaStdin = gracefulStopViaStdin;

        _process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                WorkingDirectory = workingDirectory,
                UseShellExecute = false,
                RedirectStandardInput = redirectInput || gracefulStopViaStdin,
                RedirectStandardOutput = displayLog,
                RedirectStandardError = displayLog,
                CreateNoWindow = true,
                StandardOutputEncoding = displayLog ? Encoding.UTF8 : null,
                StandardErrorEncoding = displayLog ? Encoding.UTF8 : null,
            },
            EnableRaisingEvents = true
        };

        if (environmentVars != null)
        {
            foreach (var kv in environmentVars)
            {
                _process.StartInfo.Environment[kv.Key] = kv.Value;
            }
        }

        if (displayLog)
        {
            RegisterEventHandlers();
        }
    }

    public async Task StartAsync(string pwd = null)
    {
        _process.Start();

        if (_process.StartInfo.RedirectStandardOutput)
        {
            _process.BeginOutputReadLine();
            _process.BeginErrorReadLine();
        }

        if (_process.StartInfo.RedirectStandardInput && pwd.IsNotEmpty())
        {
            await Task.Delay(10);
            await _process.StandardInput.WriteLineAsync(pwd);
        }
    }

    public async Task StopAsync()
    {
        if (_process.HasExited)
        {
            try
            {
                ExitedGracefully = _process.ExitCode == 0;
            }
            catch
            {
                ExitedGracefully = false;
            }
            return;
        }

        try
        {
            if (_process.StartInfo.RedirectStandardOutput)
            {
                try
                {
                    _process.CancelOutputRead();
                }
                catch { }
                try
                {
                    _process.CancelErrorRead();
                }
                catch { }
            }

            // Signal graceful shutdown via stdin EOF so cores like Xray can run Close()
            // and cleanly flush TUN routes, DNS, WFP filters, and Wintun handles on Windows.
            if (_gracefulStopViaStdin && _process.StartInfo.RedirectStandardInput)
            {
                try
                {
                    _process.StandardInput.Close();
                }
                catch { }

                try
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(2500));
                    await _process.WaitForExitAsync(cts.Token);
                    if (_process.HasExited)
                    {
                        try
                        {
                            ExitedGracefully = _process.ExitCode == 0;
                        }
                        catch
                        {
                            ExitedGracefully = false;
                        }
                        return;
                    }
                }
                catch (OperationCanceledException)
                {
                }
                catch { }
            }

            try
            {
                _process.Kill(true);
            }
            catch
            {
                try
                {
                    _process.Kill();
                }
                catch { }
            }

            try
            {
                using var killCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
                await _process.WaitForExitAsync(killCts.Token);
            }
            catch
            {
                await Task.Delay(100);
            }
        }
        catch (Exception ex)
        {
            await _updateFunc?.Invoke(true, ex.Message);
        }
    }

    private void RegisterEventHandlers()
    {
        void dataHandler(object sender, DataReceivedEventArgs e)
        {
            if (e.Data.IsNotEmpty())
            {
                _ = _updateFunc?.Invoke(false, e.Data + Environment.NewLine);
            }
        }

        _process.OutputDataReceived += dataHandler;
        _process.ErrorDataReceived += dataHandler;

        _process.Exited += (s, e) =>
        {
            try
            {
                _process.OutputDataReceived -= dataHandler;
                _process.ErrorDataReceived -= dataHandler;
            }
            catch
            {
            }
        };
    }

    public void Dispose()
    {
        if (_isDisposed)
        {
            return;
        }

        try
        {
            if (!_process.HasExited)
            {
                try
                {
                    _process.CancelOutputRead();
                }
                catch { }
                try
                {
                    _process.CancelErrorRead();
                }
                catch { }

                _process.Kill();
            }

            _process.Dispose();
        }
        catch (Exception ex)
        {
            _updateFunc?.Invoke(true, ex.Message);
        }

        _isDisposed = true;
        GC.SuppressFinalize(this);
    }
}
