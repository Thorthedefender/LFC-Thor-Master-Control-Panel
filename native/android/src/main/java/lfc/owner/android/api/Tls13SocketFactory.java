package lfc.owner.android.api;
import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** No lower TLS protocol fallback on a bound device connection. */
final class Tls13SocketFactory extends SSLSocketFactory {
    private final SSLSocketFactory inner;
    Tls13SocketFactory(SSLSocketFactory inner){this.inner=inner;}
    private Socket configure(Socket socket)throws IOException{
        if(!(socket instanceof SSLSocket)){socket.close();throw new IOException("TLS socket required.");}
        try{((SSLSocket)socket).setEnabledProtocols(new String[]{"TLSv1.3"});return socket;}
        catch(IllegalArgumentException unsupported){socket.close();throw new IOException("TLS 1.3 required.",unsupported);}
    }
    @Override public String[] getDefaultCipherSuites(){return inner.getDefaultCipherSuites();}
    @Override public String[] getSupportedCipherSuites(){return inner.getSupportedCipherSuites();}
    @Override public Socket createSocket()throws IOException{return configure(inner.createSocket());}
    @Override public Socket createSocket(Socket s,String host,int port,boolean auto)throws IOException{return configure(inner.createSocket(s,host,port,auto));}
    @Override public Socket createSocket(String host,int port)throws IOException{return configure(inner.createSocket(host,port));}
    @Override public Socket createSocket(String host,int port,InetAddress local,int lp)throws IOException{return configure(inner.createSocket(host,port,local,lp));}
    @Override public Socket createSocket(InetAddress host,int port)throws IOException{return configure(inner.createSocket(host,port));}
    @Override public Socket createSocket(InetAddress host,int port,InetAddress local,int lp)throws IOException{return configure(inner.createSocket(host,port,local,lp));}
}
